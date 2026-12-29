//! Host side of Tier-1 guest dispatch: serve one exec session over the
//! Firecracker UDS-backed vsock socket.
//!
//! The guest agent dials out; Firecracker forwards guest dials to a host
//! listener at `<uds_path>_<PORT>`, so the host binds that suffixed path
//! (never the bare `uds_path`, which is Firecracker's own listener),
//! waits for the connection, sends the [`ExecRequest`], streams stdio
//! chunks into the caller's writers, and returns the exit code. The
//! socket file is removed on every path.

use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;

#[cfg(unix)]
use base64::Engine;
use runner_guest_agent::ExecRequest;
#[cfg(unix)]
use runner_guest_agent::{
    decode_line, encode_line, ExecChunk, ExecResult, PtyInput, STREAM_STDERR, STREAM_STDOUT,
};
#[cfg(unix)]
use tokio::io::AsyncBufReadExt;

/// Maximum protocol line accepted from the guest (8 KiB chunks land near
/// 11 KiB base64; anything larger is a runaway or hostile guest).
#[cfg(unix)]
const MAX_LINE_BYTES: usize = 256 * 1024;

/// Host listener path for guest-initiated vsock: Firecracker forwards
/// guest dials to `<uds_path>_<PORT>` (verified against live v1.18.0;
/// the bare path is Firecracker's own host-initiated listener).
#[cfg(unix)]
pub fn guest_listen_path(uds_path: &Path) -> PathBuf {
    let mut listen = uds_path.as_os_str().to_owned();
    listen.push(format!("_{}", runner_guest_agent::GUEST_VSOCK_PORT));
    PathBuf::from(listen)
}

/// One guest protocol line read from a vsock byte stream.
#[cfg(unix)]
enum VsockLine {
    /// Complete line bytes with the terminator stripped (exactly
    /// like `Lines`: one trailing `\n`, then one trailing `\r`).
    /// EOF-terminated partial lines arrive unstripped, as before.
    Complete(Vec<u8>),
    /// A line that would exceed the byte cap: failed immediately
    /// at the cap (the session aborts, so no drain is needed).
    Overlong,
    /// Clean EOF with zero buffered bytes.
    Eof,
}

/// Read one guest line without ever buffering more than
/// [`MAX_LINE_BYTES`] for it: overlong lines (and newline-free
/// streams) fail closed immediately at the cap instead of after
/// unbounded allocation. Pipelined bytes past the newline stay
/// buffered for the next read, so keep-alive sessions behave
/// identically.
#[cfg(unix)]
async fn read_bounded_vsock_line<R>(
    reader: &mut tokio::io::BufReader<R>,
) -> std::io::Result<VsockLine>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut line: Vec<u8> = Vec::new();
    loop {
        let (take, newline) = {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                if line.is_empty() {
                    return Ok(VsockLine::Eof);
                }
                return Ok(VsockLine::Complete(line));
            }
            let (take, newline) = match chunk.iter().position(|&byte| byte == b'\n') {
                Some(index) => (index + 1, true),
                None => (chunk.len(), false),
            };
            if line.len() + take > MAX_LINE_BYTES {
                return Ok(VsockLine::Overlong);
            }
            line.extend_from_slice(&chunk[..take]);
            (take, newline)
        };
        reader.consume(take);
        if newline {
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(VsockLine::Complete(line));
        }
    }
}

/// Bind a vsock listener path after symlink/directory guards:
/// symlinked parents or paths and directories fail closed
/// (symlinks are never unlinked); only genuine stale regular
/// files and sockets are removed first. The fresh socket gets
/// owner-only `0o600` permissions.
#[cfg(unix)]
fn bind_vsock_listener(listen_path: &Path) -> Result<tokio::net::UnixListener, String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if let Some(parent) = listen_path.parent() {
        if !parent.as_os_str().is_empty() {
            match std::fs::symlink_metadata(parent) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!(
                        "vsock listen parent is a symlink, refusing: {}",
                        parent.display()
                    ));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(format!("vsock listen parent {}: {err}", parent.display()));
                }
            }
        }
    }
    match std::fs::symlink_metadata(listen_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "vsock listen path is a symlink, refusing: {}",
                listen_path.display()
            ));
        }
        Ok(meta) if meta.is_dir() => {
            return Err(format!(
                "vsock listen path is a directory, refusing: {}",
                listen_path.display()
            ));
        }
        Ok(meta) if meta.is_file() || meta.file_type().is_socket() => {
            let _ = std::fs::remove_file(listen_path);
        }
        Ok(_) => {
            return Err(format!(
                "vsock listen path is not a regular file or socket, refusing: {}",
                listen_path.display()
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!("stat {}: {err}", listen_path.display()));
        }
    }
    let listener = tokio::net::UnixListener::bind(listen_path)
        .map_err(|e| format!("bind {}: {e}", listen_path.display()))?;
    std::fs::set_permissions(listen_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {}: {e}", listen_path.display()))?;
    Ok(listener)
}

/// Dispatch one command to the guest agent and return its exit code.
/// `timeout` bounds both the guest connect wait and the whole session.
#[cfg(unix)]
pub async fn dispatch<W1, W2>(
    uds_path: &Path,
    request: &ExecRequest,
    timeout: Duration,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<i32, String>
where
    W1: tokio::io::AsyncWrite + Unpin,
    W2: tokio::io::AsyncWrite + Unpin,
{
    let listen_path = guest_listen_path(uds_path);
    let outcome = dispatch_inner(&listen_path, request, timeout, stdout, stderr).await;
    let _ = std::fs::remove_file(&listen_path);
    outcome
}

/// Windows has no vsock/UDS transport; guest dispatch fails loudly.
#[cfg(windows)]
pub async fn dispatch<W1, W2>(
    _uds_path: &Path,
    _request: &ExecRequest,
    _timeout: Duration,
    _stdout: &mut W1,
    _stderr: &mut W2,
) -> Result<i32, String>
where
    W1: tokio::io::AsyncWrite + Unpin,
    W2: tokio::io::AsyncWrite + Unpin,
{
    eprintln!("[runner] unsupported on Windows: vsock transport");
    Err("unsupported on Windows: vsock transport".to_string())
}

#[cfg(unix)]
async fn dispatch_inner<W1, W2>(
    uds_path: &Path,
    request: &ExecRequest,
    timeout: Duration,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<i32, String>
where
    W1: tokio::io::AsyncWrite + Unpin,
    W2: tokio::io::AsyncWrite + Unpin,
{
    if request.argv.is_empty() {
        return Err("no command to execute".to_string());
    }
    if request.stream_stdin == Some(true) {
        return Err(
            "streaming stdin needs VsockSession::open_pty_stream, not dispatch".to_string(),
        );
    }
    let listener = bind_vsock_listener(uds_path)?;
    let (stream, _) = tokio::time::timeout(timeout, listener.accept())
        .await
        .map_err(|_| {
            format!(
                "vsock dispatch timed out after {}s waiting for the guest",
                timeout.as_secs()
            )
        })?
        .map_err(|e| format!("accept guest connection: {e}"))?;
    let (reader, writer) = stream.into_split();
    let mut lines = tokio::io::BufReader::new(reader);
    let mut writer = writer;
    run_session(&mut lines, &mut writer, request, timeout, stdout, stderr).await
}

/// Send one request on an open guest stream and pump chunks until
/// its result frame. Shared by single-shot [`dispatch`] and the
/// persistent [`VsockSession`]; the caller owns the halves, so a
/// session keeps its reader (and any buffered bytes) across calls.
#[cfg(unix)]
async fn run_session<R, W, W1, W2>(
    reader: &mut tokio::io::BufReader<R>,
    writer: &mut W,
    request: &ExecRequest,
    timeout: Duration,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<i32, String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
    W1: tokio::io::AsyncWrite + Unpin,
    W2: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    writer
        .write_all(encode_line(request)?.as_bytes())
        .await
        .map_err(|e| format!("send exec request: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("send exec request: {e}"))?;

    let session = async {
        loop {
            let bytes = match read_bounded_vsock_line(reader)
                .await
                .map_err(|e| format!("read guest output: {e}"))?
            {
                VsockLine::Eof => {
                    return Err("guest disconnected before sending a result".to_string());
                }
                VsockLine::Overlong => {
                    return Err("guest sent an oversized protocol line".to_string());
                }
                VsockLine::Complete(bytes) => bytes,
            };
            let line = String::from_utf8(bytes)
                .map_err(|_| "read guest output: guest line is not valid UTF-8".to_string())?;
            if let Ok(result) = decode_line::<ExecResult>(&line) {
                stdout
                    .flush()
                    .await
                    .map_err(|e| format!("flush stdout: {e}"))?;
                stderr
                    .flush()
                    .await
                    .map_err(|e| format!("flush stderr: {e}"))?;
                return Ok(result.exit_code);
            }
            let chunk: ExecChunk =
                decode_line(&line).map_err(|e| format!("guest protocol error: {e}"))?;
            let data = base64::engine::general_purpose::STANDARD
                .decode(&chunk.data_b64)
                .map_err(|e| format!("guest sent invalid base64: {e}"))?;
            match chunk.stream {
                STREAM_STDOUT => stdout
                    .write_all(&data)
                    .await
                    .map_err(|e| format!("write stdout: {e}"))?,
                STREAM_STDERR => stderr
                    .write_all(&data)
                    .await
                    .map_err(|e| format!("write stderr: {e}"))?,
                other => return Err(format!("guest sent unknown stream {other}")),
            }
        }
    };
    tokio::time::timeout(timeout, session)
        .await
        .map_err(|_| format!("vsock dispatch timed out after {}s", timeout.as_secs()))?
}

/// Send one snapshot-resume reseed on its own guest session and
/// wait for the `0` ack. `timeout` bounds both the guest dial
/// wait and the ack. The guest must ack with no output chunks:
/// anything else (chunks, nonzero, EOF, oversize) fails closed —
/// a reseed that cannot be confirmed must never silently
/// precede user commands. The socket file is removed on every
/// path, mirroring [`dispatch`].
#[cfg(unix)]
pub async fn send_post_resume(
    uds_path: &Path,
    resume: &runner_guest_agent::PostResume,
    timeout: Duration,
) -> Result<(), String> {
    let listen_path = guest_listen_path(uds_path);
    let outcome = send_post_resume_inner(&listen_path, resume, timeout).await;
    let _ = std::fs::remove_file(&listen_path);
    outcome
}

/// Windows has no vsock/UDS transport; reseeds fail loudly.
#[cfg(windows)]
pub async fn send_post_resume(
    _uds_path: &Path,
    _resume: &runner_guest_agent::PostResume,
    _timeout: Duration,
) -> Result<(), String> {
    eprintln!("[runner] unsupported on Windows: vsock transport");
    Err("unsupported on Windows: vsock transport".to_string())
}

#[cfg(unix)]
async fn send_post_resume_inner(
    listen_path: &Path,
    resume: &runner_guest_agent::PostResume,
    timeout: Duration,
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let listener = bind_vsock_listener(listen_path)?;
    let (stream, _) = tokio::time::timeout(timeout, listener.accept())
        .await
        .map_err(|_| {
            format!(
                "vsock reseed timed out after {}s waiting for the guest",
                timeout.as_secs()
            )
        })?
        .map_err(|e| format!("accept guest connection: {e}"))?;
    let (reader, mut writer) = stream.into_split();
    let line = runner_guest_agent::encode_line(resume)?;
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|e| format!("send post_resume: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("send post_resume: {e}"))?;
    let mut lines = tokio::io::BufReader::new(reader);
    let ack = async {
        let bytes = match read_bounded_vsock_line(&mut lines)
            .await
            .map_err(|e| format!("read reseed ack: {e}"))?
        {
            VsockLine::Eof => {
                return Err("guest disconnected before the reseed ack".to_string());
            }
            VsockLine::Overlong => {
                return Err("guest sent an oversized protocol line".to_string());
            }
            VsockLine::Complete(bytes) => bytes,
        };
        let line = String::from_utf8(bytes)
            .map_err(|_| "read reseed ack: guest line is not valid UTF-8".to_string())?;
        let result: ExecResult =
            decode_line(&line).map_err(|e| format!("guest reseed ack error: {e}"))?;
        if result.exit_code != 0 {
            return Err(format!(
                "guest refused the reseed (exit {})",
                result.exit_code
            ));
        }
        Ok(())
    };
    tokio::time::timeout(timeout, ack)
        .await
        .map_err(|_| format!("vsock reseed timed out after {}s", timeout.as_secs()))?
}

/// One persistent guest connection serving sequential commands.
///
/// `connect` binds `guest_listen_path(uds_path)` and accepts the
/// guest's dial; every [`exec`](Self::exec) pins `keep_alive` so
/// the in-guest agent stays up between calls. [`close`](Self::close)
/// shuts the stream down (the guest loop exits cleanly on host
/// EOF) and removes the socket file; `Drop` removes the file on
/// every path.
#[cfg(unix)]
pub struct VsockSession {
    listen_path: PathBuf,
    reader: Option<tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>>,
    writer: Option<tokio::net::unix::OwnedWriteHalf>,
}

#[cfg(unix)]
impl VsockSession {
    /// Accept one persistent guest connection. `timeout` bounds the
    /// guest dial wait only; each [`exec`](Self::exec) enforces its
    /// own timeout.
    pub async fn connect(uds_path: &Path, timeout: Duration) -> Result<Self, String> {
        let listen_path = guest_listen_path(uds_path);
        let listener = bind_vsock_listener(&listen_path)?;
        let (stream, _) = tokio::time::timeout(timeout, listener.accept())
            .await
            .map_err(|_| {
                format!(
                    "vsock session timed out after {}s waiting for the guest",
                    timeout.as_secs()
                )
            })?
            .map_err(|e| format!("accept guest connection: {e}"))?;
        drop(listener);
        let (reader, writer) = stream.into_split();
        Ok(Self {
            listen_path,
            reader: Some(tokio::io::BufReader::new(reader)),
            writer: Some(writer),
        })
    }

    /// Run one command on the kept-alive stream, streaming chunks
    /// into the caller writers up to the result frame.
    pub async fn exec<W1, W2>(
        &mut self,
        request: &ExecRequest,
        timeout: Duration,
        stdout: &mut W1,
        stderr: &mut W2,
    ) -> Result<i32, String>
    where
        W1: tokio::io::AsyncWrite + Unpin,
        W2: tokio::io::AsyncWrite + Unpin,
    {
        if request.argv.is_empty() {
            return Err("no command to execute".to_string());
        }
        if request.stream_stdin == Some(true) {
            return Err(
                "streaming stdin needs VsockSession::open_pty_stream, not exec".to_string(),
            );
        }
        let (reader, writer) = self.halves()?;
        let mut live = request.clone();
        live.keep_alive = Some(true);
        // Non-streaming execs never park a guest stdin pump, so no
        // end marker is needed: the stream stays reusable as-is.
        run_session(reader, writer, &live, timeout, stdout, stderr).await
    }

    /// Open an interactive PTY stream: the request (which must
    /// carry a `pty` spec) is sent now; stdin, resizes, and output
    /// chunks then flow through the returned handle until
    /// [`PtyStream::finish`]. The session borrows into the stream,
    /// so no other exec runs concurrently on it.
    pub async fn open_pty_stream(
        &mut self,
        request: &ExecRequest,
    ) -> Result<PtyStream<'_>, String> {
        use tokio::io::AsyncWriteExt;
        if request.argv.is_empty() {
            return Err("no command to execute".to_string());
        }
        let spec = request
            .pty
            .as_ref()
            .ok_or_else(|| "pty stream needs a pty spec".to_string())?;
        runner_guest_agent::validate_pty_spec(spec)?;
        let (reader, writer) = self.halves()?;
        let mut live = request.clone();
        live.keep_alive = Some(true);
        // Opt the guest into its stdin pump: mid-session frames,
        // resizes, and the end marker all key off this flag.
        live.stream_stdin = Some(true);
        writer
            .write_all(encode_line(&live)?.as_bytes())
            .await
            .map_err(|e| format!("send pty request: {e}"))?;
        writer
            .flush()
            .await
            .map_err(|e| format!("send pty request: {e}"))?;
        Ok(PtyStream {
            reader,
            writer,
            exit_code: None,
        })
    }

    /// Query the in-guest service supervisor without spawning a
    /// shell (the `SERVICE_STATUS_SENTINEL` short-circuit).
    pub async fn query_services(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<runner_guest_agent::GuestServiceStatus>, String> {
        use runner_guest_agent::SERVICE_STATUS_SENTINEL;
        let request = ExecRequest {
            pty: None,
            stdin_b64: None,
            argv: vec![SERVICE_STATUS_SENTINEL.to_string()],
            cwd: "/".to_string(),
            env: Vec::new(),
            timeout_secs: timeout.as_secs().max(1),
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: Some(true),
            services: Vec::new(),
            stream_stdin: None,
            secret_proxy: None,
        };
        let mut payload = Vec::new();
        let mut discarded = Vec::new();
        let code = self
            .exec(&request, timeout, &mut payload, &mut discarded)
            .await?;
        if code != 0 {
            return Err(format!("service status query exited with {code}"));
        }
        serde_json::from_slice(&payload)
            .map_err(|e| format!("service status query returned invalid JSON: {e}"))
    }

    /// Shut the guest stream down and remove the socket file.
    pub async fn close(&mut self) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        if let Some(mut writer) = self.writer.take() {
            writer
                .shutdown()
                .await
                .map_err(|e| format!("shutdown vsock session: {e}"))?;
        }
        self.reader.take();
        let _ = std::fs::remove_file(&self.listen_path);
        Ok(())
    }

    /// Proxy raw bytes between the guest stream and one peer
    /// (a loopback TCP connection for `runner machine port`)
    /// until both directions reach EOF. The peer speaks the
    /// agent session protocol: bytes are relayed verbatim,
    /// never framed or interpreted here. Each finished
    /// direction shuts its writer down so EOF propagates and
    /// the other direction drains instead of hanging. Returns
    /// `(from_guest, to_guest)` byte counts. The session's
    /// stream is consumed (a second call fails closed); the
    /// socket file still drops via [`close`](Self::close).
    pub async fn proxy<S>(&mut self, peer: S) -> Result<(u64, u64), String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;
        // Borrow-check first so a half-closed session errors
        // without eating the remaining half.
        self.halves()?;
        let mut reader = self.reader.take().expect("halves checked");
        let mut writer = self.writer.take().expect("halves checked");
        let (mut peer_read, mut peer_write) = tokio::io::split(peer);
        // Each direction shuts its sink down at source EOF so
        // FINs propagate instead of hanging the other copy.
        let up = async move {
            let bytes = tokio::io::copy(&mut peer_read, &mut writer).await?;
            writer.shutdown().await?;
            std::io::Result::Ok(bytes)
        };
        let down = async move {
            let bytes = tokio::io::copy(&mut reader, &mut peer_write).await?;
            peer_write.shutdown().await?;
            std::io::Result::Ok(bytes)
        };
        let mut up = Box::pin(up);
        let mut down = Box::pin(down);
        let (mut up_done, mut down_done) = (false, false);
        let (mut up_bytes, mut down_bytes) = (0u64, 0u64);
        loop {
            tokio::select! {
                result = &mut up, if !up_done => {
                    up_bytes = result.map_err(|e| format!("proxy to guest: {e}"))?;
                    up_done = true;
                }
                result = &mut down, if !down_done => {
                    down_bytes = result.map_err(|e| format!("proxy from guest: {e}"))?;
                    down_done = true;
                }
            }
            if up_done && down_done {
                break;
            }
        }
        Ok((down_bytes, up_bytes))
    }

    fn halves(
        &mut self,
    ) -> Result<
        (
            &mut tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>,
            &mut tokio::net::unix::OwnedWriteHalf,
        ),
        String,
    > {
        match (self.reader.as_mut(), self.writer.as_mut()) {
            (Some(reader), Some(writer)) => Ok((reader, writer)),
            _ => Err("vsock session is closed".to_string()),
        }
    }
}

#[cfg(unix)]
impl Drop for VsockSession {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.listen_path);
    }
}

/// Send the PTY end-of-input marker: releases the guest stdin
/// reader so a reused stream's next request line is not eaten.
#[cfg(unix)]
async fn send_pty_end(writer: &mut tokio::net::unix::OwnedWriteHalf) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let end = PtyInput {
        stdin_b64: None,
        resize: None,
        end: true,
    };
    writer
        .write_all(encode_line(&end)?.as_bytes())
        .await
        .map_err(|e| format!("send pty end marker: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("send pty end marker: {e}"))
}

/// One interactive PTY exec on a [`VsockSession`]: stdin and
/// resizes flow guest-ward while output chunks stream back,
/// until the result frame lands. Created by
/// [`VsockSession::open_pty_stream`]; draining to `None` (or
/// [`finish`](Self::finish)) sends the end marker, so dropping
/// a drained stream leaves the session reusable. Dropping
/// mid-exec abandons the read side — close the session after.
#[cfg(unix)]
pub struct PtyStream<'a> {
    reader: &'a mut tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: &'a mut tokio::net::unix::OwnedWriteHalf,
    exit_code: Option<i32>,
}

#[cfg(unix)]
impl PtyStream<'_> {
    /// Write keystrokes to the guest PTY master. Refused after
    /// the result frame (the stream is finished, not broken —
    /// open a new one).
    pub async fn write_stdin(&mut self, data: &[u8]) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        self.check_open()?;
        let input = PtyInput {
            stdin_b64: Some(base64::engine::general_purpose::STANDARD.encode(data)),
            resize: None,
            end: false,
        };
        self.writer
            .write_all(encode_line(&input)?.as_bytes())
            .await
            .map_err(|e| format!("send pty stdin: {e}"))?;
        self.writer
            .flush()
            .await
            .map_err(|e| format!("send pty stdin: {e}"))
    }

    /// Resize the guest terminal (validated here; the guest
    /// re-validates before the ioctl). Refused after the result.
    pub async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        self.check_open()?;
        let size = runner_guest_agent::PtySpec { cols, rows };
        runner_guest_agent::validate_pty_spec(&size)?;
        let input = PtyInput {
            stdin_b64: None,
            resize: Some(size),
            end: false,
        };
        self.writer
            .write_all(encode_line(&input)?.as_bytes())
            .await
            .map_err(|e| format!("send pty resize: {e}"))?;
        self.writer
            .flush()
            .await
            .map_err(|e| format!("send pty resize: {e}"))
    }

    /// Read the next output chunk (`timeout` bounds each read, so
    /// idle interactive sessions never trip it). `Ok(None)` is the
    /// result frame: the exit code lands in [`exit_code`](Self::exit_code),
    /// the end marker goes out, and later calls stay `None`.
    /// PTY output is merged `STREAM_STDOUT` — any other stream id
    /// is a protocol violation and fails closed.
    pub async fn next_chunk(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        if self.exit_code.is_some() {
            return Ok(None);
        }
        let bytes = match tokio::time::timeout(timeout, read_bounded_vsock_line(self.reader))
            .await
            .map_err(|_| {
                format!(
                    "pty stream timed out after {}s waiting for the guest",
                    timeout.as_secs()
                )
            })?
            .map_err(|e| format!("read pty output: {e}"))?
        {
            VsockLine::Eof => {
                return Err("guest disconnected before sending a result".to_string());
            }
            VsockLine::Overlong => {
                return Err("guest sent an oversized protocol line".to_string());
            }
            VsockLine::Complete(bytes) => bytes,
        };
        let line = String::from_utf8(bytes)
            .map_err(|_| "read pty output: guest line is not valid UTF-8".to_string())?;
        if let Ok(result) = decode_line::<ExecResult>(&line) {
            self.exit_code = Some(result.exit_code);
            send_pty_end(self.writer).await?;
            return Ok(None);
        }
        let chunk: ExecChunk =
            decode_line(&line).map_err(|e| format!("guest protocol error: {e}"))?;
        if chunk.stream != STREAM_STDOUT {
            return Err(format!(
                "pty stream got stream {} (want merged stdout {})",
                chunk.stream, STREAM_STDOUT
            ));
        }
        base64::engine::general_purpose::STANDARD
            .decode(&chunk.data_b64)
            .map(Some)
            .map_err(|e| format!("guest sent invalid base64: {e}"))
    }

    /// Exit code once the result frame has landed (`None` until).
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Drain output to the result frame and return the exit code
    /// (`timeout` per chunk, as in [`next_chunk`](Self::next_chunk)).
    pub async fn finish(mut self, timeout: Duration) -> Result<i32, String> {
        loop {
            if self.next_chunk(timeout).await?.is_none() {
                break;
            }
        }
        self.exit_code
            .ok_or_else(|| "pty stream ended without a result".to_string())
    }

    fn check_open(&self) -> Result<(), String> {
        if self.exit_code.is_some() {
            return Err("pty stream is finished".to_string());
        }
        Ok(())
    }
}

/// Drive one interactive PTY stream to completion: forward
/// stdin bytes to the guest, apply queued resizes, and copy
/// output chunks to `stdout` until the result frame lands.
///
/// Poll-based, never `select!`: cancelling
/// [`PtyStream::next_chunk`] mid-line would drop bytes already
/// pulled into its line buffer, so each leg runs to its own
/// `poll` timeout in turn (`poll` bounds idle latency, not the
/// session). Host stdin EOF ends the input leg only — the drain
/// continues until the guest exits or `overall_timeout`
/// (checked per lap) expires.
#[cfg(unix)]
pub async fn drive_pty_stream_interactive<R, W>(
    stream: &mut PtyStream<'_>,
    stdin: &mut R,
    stdout: &mut W,
    resize_rx: Option<tokio::sync::mpsc::UnboundedReceiver<(u16, u16)>>,
    poll: Duration,
    overall_timeout: Duration,
) -> Result<i32, String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let deadline = std::time::Instant::now() + overall_timeout;
    let mut stdin_done = false;
    let mut resize_rx = resize_rx;
    let mut input = vec![0u8; 4096];
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "pty attach timed out after {}s",
                overall_timeout.as_secs()
            ));
        }
        if !stdin_done {
            match tokio::time::timeout(poll, stdin.read(&mut input)).await {
                Ok(Ok(0)) => stdin_done = true,
                Ok(Ok(n)) => stream.write_stdin(&input[..n]).await?,
                Ok(Err(e)) => return Err(format!("read attach stdin: {e}")),
                Err(_) => {}
            }
        }
        if let Some(rx) = resize_rx.as_mut() {
            while let Ok((cols, rows)) = rx.try_recv() {
                stream.resize(cols, rows).await?;
            }
        }
        match stream.next_chunk(poll).await {
            Ok(None) => {
                return stream
                    .exit_code()
                    .ok_or_else(|| "pty stream ended without a result".to_string());
            }
            Ok(Some(bytes)) => {
                stdout
                    .write_all(&bytes)
                    .await
                    .map_err(|e| format!("write attach stdout: {e}"))?;
                stdout
                    .flush()
                    .await
                    .map_err(|e| format!("write attach stdout: {e}"))?;
            }
            // Idle poll lap: no guest output yet, keep driving.
            Err(error) if error.contains("timed out") => {}
            Err(error) => return Err(error),
        }
    }
}

/// Windows has no vsock/UDS transport; the session constructor
/// fails loudly like [`dispatch`].
#[cfg(windows)]
pub struct VsockSession {
    _private: (),
}

#[cfg(windows)]
impl VsockSession {
    pub async fn connect(_uds_path: &Path, _timeout: Duration) -> Result<Self, String> {
        eprintln!("[runner] unsupported on Windows: vsock transport");
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn exec<W1, W2>(
        &mut self,
        _request: &ExecRequest,
        _timeout: Duration,
        _stdout: &mut W1,
        _stderr: &mut W2,
    ) -> Result<i32, String>
    where
        W1: tokio::io::AsyncWrite + Unpin,
        W2: tokio::io::AsyncWrite + Unpin,
    {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn query_services(
        &mut self,
        _timeout: Duration,
    ) -> Result<Vec<runner_guest_agent::GuestServiceStatus>, String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn open_pty_stream(
        &mut self,
        _request: &ExecRequest,
    ) -> Result<PtyStream<'_>, String> {
        eprintln!("[runner] unsupported on Windows: vsock transport");
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn close(&mut self) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn proxy<S>(&mut self, _peer: S) -> Result<(u64, u64), String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        eprintln!("[runner] unsupported on Windows: vsock transport");
        Err("unsupported on Windows: vsock transport".to_string())
    }
}

/// Windows has no vsock/UDS transport; the stream handle exists
/// only so cross-platform callers compile (it is never built —
/// [`VsockSession::open_pty_stream`] always fails first).
#[cfg(windows)]
pub struct PtyStream<'a> {
    _session: &'a mut VsockSession,
}

#[cfg(windows)]
impl PtyStream<'_> {
    pub async fn write_stdin(&mut self, _data: &[u8]) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn resize(&mut self, _cols: u16, _rows: u16) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn next_chunk(&mut self, _timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub fn exit_code(&self) -> Option<i32> {
        None
    }

    pub async fn finish(self, _timeout: Duration) -> Result<i32, String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }
}

/// Idle keepalive: Ping when no guest frame arrives this long.
#[cfg(unix)]
pub const MUX_KEEPALIVE: Duration = Duration::from_secs(15);
/// Receive stall: reconnect when no guest frame arrives this long.
#[cfg(unix)]
pub const MUX_RECV_TIMEOUT: Duration = Duration::from_secs(45);
/// Winch debounce: the trailing size applies after this quiet window.
#[cfg(unix)]
pub const MUX_RESIZE_DEBOUNCE: Duration = Duration::from_millis(50);
/// Dial wait for (re)connects.
#[cfg(unix)]
const MUX_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Hello parameters for [`MuxSession::connect`].
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct MuxHelloParams {
    /// Client identity (reconnects reuse it to resume the slot).
    pub client_id: String,
    /// Observer flag (output only, no writes).
    pub read_only: bool,
    /// Client screen width (replay sizing).
    pub cols: u16,
    /// Client screen height (replay sizing).
    pub rows: u16,
    /// Pane to attach (lobby when absent).
    pub pane: Option<u16>,
    /// Replay cursor, next expected generation.
    pub last_gen: u64,
    /// Replay cursor, next expected sequence.
    pub last_seq: u64,
}

/// Server greeting: slot identity, membership, existing panes.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct MuxWelcome {
    /// Broker slot token (128-bit identity, hex).
    pub slot_token: String,
    /// Pane-membership epoch.
    pub membership_gen: u64,
    /// Existing pane ids.
    pub panes: Vec<u16>,
}

/// One `mux/v1` client connection: hello, binary frames, cursor
/// tracking, and reconnect-with-resume. The guest agent dials out;
/// like [`VsockSession`], the host binds the suffixed listener path
/// and accepts the connection, then speaks mux frames instead of
/// exec lines. [`close`](Self::close) detaches and removes the
/// socket file; `Drop` removes the file on every path.
#[cfg(unix)]
pub struct MuxSession {
    listen_path: PathBuf,
    reader: Option<tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>>,
    writer: Option<tokio::net::unix::OwnedWriteHalf>,
    decoder: runner_guest_agent::mux::FrameDecoder,
    params: MuxHelloParams,
    cursor: (u64, u64),
    last_rx: std::time::Instant,
    nonce: u64,
}

#[cfg(unix)]
impl MuxSession {
    /// Accept one mux client connection and open the session: send
    /// the hello line, read the greeting. `timeout` bounds the guest
    /// dial wait only.
    pub async fn connect(
        uds_path: &Path,
        timeout: Duration,
        params: &MuxHelloParams,
    ) -> Result<(Self, MuxWelcome), String> {
        let listen_path = guest_listen_path(uds_path);
        let (reader, writer) = Self::accept(&listen_path, timeout).await?;
        let mut session = Self {
            listen_path,
            reader: Some(tokio::io::BufReader::new(reader)),
            writer: Some(writer),
            decoder: runner_guest_agent::mux::FrameDecoder::new(),
            params: params.clone(),
            cursor: (params.last_gen, params.last_seq),
            last_rx: std::time::Instant::now(),
            nonce: 0,
        };
        let welcome = session.say_hello(params).await?;
        Ok((session, welcome))
    }

    /// Bind the suffixed listener path and accept the guest dial.
    async fn accept(
        listen_path: &Path,
        timeout: Duration,
    ) -> Result<
        (
            tokio::net::unix::OwnedReadHalf,
            tokio::net::unix::OwnedWriteHalf,
        ),
        String,
    > {
        let listener = bind_vsock_listener(listen_path)?;
        let (stream, _) = tokio::time::timeout(timeout, listener.accept())
            .await
            .map_err(|_| {
                format!(
                    "mux session timed out after {}s waiting for the guest",
                    timeout.as_secs()
                )
            })?
            .map_err(|e| format!("accept guest connection: {e}"))?;
        drop(listener);
        Ok(stream.into_split())
    }

    /// Send the hello line and read the greeting frame.
    async fn say_hello(&mut self, params: &MuxHelloParams) -> Result<MuxWelcome, String> {
        use runner_guest_agent::mux::ControlMsg;
        use tokio::io::AsyncWriteExt;
        let line = serde_json::to_string(&ControlMsg::Hello {
            mux_protocol: runner_guest_agent::mux::MUX_PROTOCOL.to_string(),
            client_id: params.client_id.clone(),
            read_only: params.read_only,
            cols: params.cols,
            rows: params.rows,
            pane: params.pane,
            last_gen: params.last_gen,
            last_seq: params.last_seq,
        })
        .map_err(|e| format!("encode mux hello: {e}"))?;
        let writer = self.writer.as_mut().ok_or("mux session is closed")?;
        writer
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("send mux hello: {e}"))?;
        writer
            .write_all(b"\n")
            .await
            .map_err(|e| format!("send mux hello: {e}"))?;
        writer
            .flush()
            .await
            .map_err(|e| format!("send mux hello: {e}"))?;
        let frame = self
            .recv_frame(Duration::from_secs(10))
            .await?
            .ok_or_else(|| "guest closed the mux session before greeting".to_string())?;
        match ControlMsg::decode(&frame.payload).map_err(|e| format!("decode mux greeting: {e}"))? {
            ControlMsg::Welcome {
                slot_token,
                membership_gen,
                panes,
                ..
            } => Ok(MuxWelcome {
                slot_token,
                membership_gen,
                panes,
            }),
            ControlMsg::ErrMsg { code, message } => {
                Err(format!("mux hello rejected ({code}): {message}"))
            }
            _ => Err("mux greeting was not a Welcome".to_string()),
        }
    }

    /// Replay cursor (next expected generation/sequence).
    pub fn cursor(&self) -> (u64, u64) {
        self.cursor
    }

    /// Pin the pane [`reconnect`](Self::reconnect) re-hellos onto
    /// (reconnects otherwise land in the lobby and replay nothing).
    pub fn set_pane(&mut self, pane: Option<u16>) {
        self.params.pane = pane;
    }

    /// When the last guest frame arrived (keepalive accounting).
    pub fn last_rx(&self) -> std::time::Instant {
        self.last_rx
    }

    fn halves(
        &mut self,
    ) -> Result<
        (
            &mut tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>,
            &mut tokio::net::unix::OwnedWriteHalf,
        ),
        String,
    > {
        match (self.reader.as_mut(), self.writer.as_mut()) {
            (Some(reader), Some(writer)) => Ok((reader, writer)),
            _ => Err("mux session is closed".to_string()),
        }
    }

    /// Send one frame.
    pub async fn send_frame(
        &mut self,
        frame: &runner_guest_agent::mux::MuxFrame,
    ) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        let (_, writer) = self.halves()?;
        writer
            .write_all(&frame.encode())
            .await
            .map_err(|e| format!("send mux frame: {e}"))?;
        writer
            .flush()
            .await
            .map_err(|e| format!("send mux frame: {e}"))
    }

    /// Send a control message on `pane`.
    pub async fn send_control(
        &mut self,
        pane: u16,
        msg: &runner_guest_agent::mux::ControlMsg,
    ) -> Result<(), String> {
        let frame = msg
            .frame(pane, 0)
            .map_err(|e| format!("encode mux control: {e}"))?;
        self.send_frame(&frame).await
    }

    /// Send stdin bytes to `pane`.
    pub async fn send_data(&mut self, pane: u16, bytes: &[u8]) -> Result<(), String> {
        use runner_guest_agent::mux::{FrameKind, MuxFrame};
        self.send_frame(&MuxFrame {
            pane,
            seq: 0,
            kind: FrameKind::Data,
            payload: bytes.to_vec(),
        })
        .await
    }

    /// Send a terminal resize to `pane`.
    pub async fn send_resize(&mut self, pane: u16, cols: u16, rows: u16) -> Result<(), String> {
        use runner_guest_agent::mux::{self, FrameKind, MuxFrame};
        self.send_frame(&MuxFrame {
            pane,
            seq: 0,
            kind: FrameKind::Resize,
            payload: mux::encode_resize(cols, rows),
        })
        .await
    }

    /// Acknowledge `seq` on `pane` (highest contiguous received).
    pub async fn ack(&mut self, pane: u16, seq: u64) -> Result<(), String> {
        use runner_guest_agent::mux::{self, FrameKind, MuxFrame};
        self.send_frame(&MuxFrame {
            pane,
            seq: 0,
            kind: FrameKind::Ack,
            payload: mux::encode_ack(seq),
        })
        .await
    }

    /// Liveness probe (doubles as a writer-lease beat).
    pub async fn ping(&mut self) -> Result<(), String> {
        use runner_guest_agent::mux::ControlMsg;
        self.nonce += 1;
        let nonce = self.nonce;
        self.send_control(0, &ControlMsg::Ping { nonce }).await
    }

    /// Spawn a pane; the server auto-attaches and claims the lease.
    pub async fn create_pane(
        &mut self,
        cols: u16,
        rows: u16,
        argv: Vec<String>,
        cwd: String,
        env: Vec<(String, String)>,
    ) -> Result<(), String> {
        use runner_guest_agent::mux::ControlMsg;
        self.send_control(
            0,
            &ControlMsg::CreatePane {
                cols,
                rows,
                argv,
                cwd,
                env,
            },
        )
        .await
    }

    /// Spawn a pane and wait for the create resync naming it.
    pub async fn create_pane_wait(
        &mut self,
        cols: u16,
        rows: u16,
        argv: Vec<String>,
        cwd: String,
        env: Vec<(String, String)>,
    ) -> Result<u16, String> {
        use runner_guest_agent::mux::{ControlMsg, FrameKind};
        self.create_pane(cols, rows, argv, cwd, env).await?;
        for _ in 0..200 {
            let frame = self
                .recv_frame(Duration::from_secs(10))
                .await?
                .ok_or_else(|| "mux server went quiet during pane create".to_string())?;
            if frame.kind == FrameKind::Control {
                if let Ok(ControlMsg::Resync { pane, .. }) = ControlMsg::decode(&frame.payload) {
                    return Ok(pane);
                }
                if let Ok(ControlMsg::ErrMsg { code, message }) = ControlMsg::decode(&frame.payload)
                {
                    return Err(format!("mux pane create rejected ({code}): {message}"));
                }
            }
        }
        Err("mux server never confirmed the pane create".to_string())
    }

    /// Tree-kill a live pane, or reap an exited one.
    pub async fn kill_pane(&mut self, pane: u16) -> Result<(), String> {
        use runner_guest_agent::mux::ControlMsg;
        self.send_control(0, &ControlMsg::KillPane { pane }).await
    }

    /// Claim a writer lease, revoking any holder.
    pub async fn takeover(&mut self, pane: u16) -> Result<(), String> {
        use runner_guest_agent::mux::ControlMsg;
        self.send_control(0, &ControlMsg::Takeover { pane }).await
    }

    /// Voluntarily release a held writer lease.
    pub async fn handoff(&mut self, pane: u16) -> Result<(), String> {
        use runner_guest_agent::mux::ControlMsg;
        self.send_control(0, &ControlMsg::Handoff { pane }).await
    }

    /// Leave (panes survive on the server).
    pub async fn detach(&mut self) -> Result<(), String> {
        use runner_guest_agent::mux::ControlMsg;
        self.send_control(0, &ControlMsg::Detach {}).await
    }

    /// Read one frame, `None` on `timeout` (idle, not an error).
    /// Advances the replay cursor on `Data`/`Resync` and stamps
    /// `last_rx` on every frame. `Err` only on EOF or breakage.
    pub async fn recv_frame(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<runner_guest_agent::mux::MuxFrame>, String> {
        use runner_guest_agent::mux::{ControlMsg, FrameKind, MUX_HEADER_LEN};
        use tokio::io::AsyncReadExt;
        let deadline = std::time::Instant::now() + timeout;
        let (reader, _) = self.halves()?;
        let mut header = [0u8; MUX_HEADER_LEN];
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match tokio::time::timeout(remaining, reader.read_exact(&mut header)).await {
            Err(_) => return Ok(None),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err("guest closed the mux session".to_string());
            }
            Ok(Err(e)) => return Err(format!("read mux frame: {e}")),
            Ok(Ok(_)) => {}
        }
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        if !(MUX_HEADER_LEN..=runner_guest_agent::mux::MUX_FRAME_MAX).contains(&len) {
            return Err(format!("guest sent a bad mux frame length {len}"));
        }
        let mut rest = vec![0u8; len - MUX_HEADER_LEN];
        let (reader, _) = self.halves()?;
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match tokio::time::timeout(remaining, reader.read_exact(&mut rest)).await {
            Err(_) => return Ok(None),
            Ok(Err(e)) => return Err(format!("read mux frame: {e}")),
            Ok(Ok(_)) => {}
        }
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&rest);
        let frame = self
            .decoder
            .push(&bytes)
            .map_err(|e| format!("guest broke mux framing: {e}"))?
            .pop()
            .ok_or_else(|| "guest sent a short mux frame".to_string())?;
        self.last_rx = std::time::Instant::now();
        // Track the replay cursor: Data advances past its ring
        // sequence, Resync jumps to the snapshot cursor.
        match frame.kind {
            FrameKind::Data => {
                self.cursor.1 = self.cursor.1.max(frame.seq.saturating_add(1));
            }
            FrameKind::Control => {
                if let Ok(ControlMsg::Resync { snapshot, .. }) = ControlMsg::decode(&frame.payload)
                {
                    self.cursor = (snapshot.gen, snapshot.seq);
                }
            }
            FrameKind::Resize | FrameKind::Ack => {}
        }
        Ok(Some(frame))
    }

    /// Quietly drop the transport without detaching (sleep handover):
    /// the server drops the client on EOF while panes survive, and
    /// [`reconnect`](Self::reconnect) resumes the slot by client id.
    /// The socket file goes too, so the rebound listener is the only
    /// path a re-dialer can observe (a stale file would refuse).
    pub async fn suspend(&mut self) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        if let Some(mut writer) = self.writer.take() {
            let _ = writer.shutdown().await;
        }
        self.reader.take();
        self.decoder = runner_guest_agent::mux::FrameDecoder::new();
        let _ = std::fs::remove_file(&self.listen_path);
        Ok(())
    }

    /// Re-dial and re-hello with the same client id and the tracked
    /// cursor, so the server replays `Delta`/`VtSnapshot` catch-up.
    /// The caller re-dials the guest side (a fresh guest connection
    /// per session, like the initial [`connect`](Self::connect)).
    pub async fn reconnect(&mut self, uds_path: &Path) -> Result<MuxWelcome, String> {
        let listen_path = guest_listen_path(uds_path);
        self.listen_path = listen_path.clone();
        let (reader, writer) = Self::accept(&listen_path, MUX_DIAL_TIMEOUT).await?;
        self.reader = Some(tokio::io::BufReader::new(reader));
        self.writer = Some(writer);
        self.decoder = runner_guest_agent::mux::FrameDecoder::new();
        self.last_rx = std::time::Instant::now();
        let mut params = self.params.clone();
        (params.last_gen, params.last_seq) = self.cursor;
        self.say_hello(&params).await
    }

    /// Detach (best effort), shut the stream down, remove the socket.
    pub async fn close(&mut self) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        if self.writer.is_some() {
            let _ = self.detach().await;
        }
        if let Some(mut writer) = self.writer.take() {
            let _ = writer.shutdown().await;
        }
        self.reader.take();
        let _ = std::fs::remove_file(&self.listen_path);
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for MuxSession {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.listen_path);
    }
}

/// How a driven mux attach ended.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxExit {
    /// Host stdin hit EOF (or the caller detached): panes survive.
    Detached,
    /// The pane exited with this code.
    Exited(i32),
    /// The pane is gone server-side (reaped or never existed).
    PaneGone,
}

/// Knobs for [`drive_mux_interactive`] (bundled: nine loose
/// params would trip the arity lint and scramble call sites).
#[cfg(unix)]
pub struct MuxDriveConfig {
    /// Pane under drive (data/exit source, reconnect target).
    pub pane: u16,
    /// Winch sizes (debounced before send).
    pub resize_rx: Option<tokio::sync::mpsc::UnboundedReceiver<(u16, u16)>>,
    /// Power transitions (sleep handover when present).
    pub power_rx: Option<tokio::sync::broadcast::Receiver<runner_core::power::PowerEvent>>,
    /// UDS path to re-dial on reconnect.
    pub uds_path: PathBuf,
    /// Per-leg poll quantum.
    pub poll: Duration,
    /// Whole-drive deadline (sleep parking included).
    pub overall_timeout: Duration,
}

/// Drive one attached pane interactively: stdin bytes guest-ward,
/// debounced resizes, power-sleep handover with reconnect, output
/// (`Data` payloads and `Resync` redraws) to `stdout`, until stdin
/// EOF, pane exit, or `overall_timeout`.
///
/// Poll-based, never `select!`: cancelling [`MuxSession::recv_frame`]
/// mid-frame would drop bytes already pulled into locals, so each
/// leg runs to its own `poll` timeout in turn. Keepalives Ping past
/// [`MUX_KEEPALIVE`] idle; a stall past [`MUX_RECV_TIMEOUT`]
/// reconnects and replays from the tracked cursor automatically.
/// `PreparingSleep` suspends the transport and parks for `Resumed`,
/// then reconnects the same way (panes never die on sleep).
#[cfg(unix)]
pub async fn drive_mux_interactive<R, W>(
    session: &mut MuxSession,
    stdin: &mut R,
    stdout: &mut W,
    config: MuxDriveConfig,
) -> Result<MuxExit, String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use runner_core::power::PowerEvent;
    use runner_guest_agent::mux::{ActivityState, ControlMsg, FrameKind};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let MuxDriveConfig {
        pane,
        mut resize_rx,
        mut power_rx,
        uds_path,
        poll,
        overall_timeout,
    } = config;
    // Reconnects re-hello onto this pane (never the lobby).
    session.set_pane(Some(pane));
    let deadline = std::time::Instant::now() + overall_timeout;
    let mut pending_resize: Option<((u16, u16), std::time::Instant)> = None;
    let mut input = vec![0u8; 4096];
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "mux attach timed out after {}s",
                overall_timeout.as_secs()
            ));
        }
        // Sleep handover: suspend now, park for resume, reconnect.
        if let Some(rx) = power_rx.as_mut() {
            match rx.try_recv() {
                Ok(PowerEvent::PreparingSleep { .. }) => {
                    session.suspend().await?;
                    loop {
                        if std::time::Instant::now() >= deadline {
                            return Err("mux attach timed out waiting for resume".to_string());
                        }
                        match tokio::time::timeout(poll, rx.recv()).await {
                            Ok(Ok(PowerEvent::Resumed)) => break,
                            Ok(Ok(_)) => {}
                            Ok(Err(_)) => {
                                return Err("power watcher closed during sleep".to_string());
                            }
                            Err(_) => {}
                        }
                    }
                    session.reconnect(&uds_path).await?;
                    continue;
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {}
                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                    power_rx = None;
                }
            }
        }
        // Host stdin EOF detaches (panes survive server-side).
        match tokio::time::timeout(poll, stdin.read(&mut input)).await {
            Ok(Ok(0)) => {
                let _ = session.detach().await;
                return Ok(MuxExit::Detached);
            }
            Ok(Ok(n)) => session.send_data(pane, &input[..n]).await?,
            Ok(Err(e)) => return Err(format!("read mux stdin: {e}")),
            Err(_) => {}
        }
        if let Some(rx) = resize_rx.as_mut() {
            while let Ok(size) = rx.try_recv() {
                pending_resize = Some((size, std::time::Instant::now()));
            }
        }
        if let Some(((cols, rows), since)) = pending_resize {
            if since.elapsed() >= MUX_RESIZE_DEBOUNCE {
                pending_resize = None;
                session.send_resize(pane, cols, rows).await?;
            }
        }
        match session.recv_frame(poll).await {
            Err(error) => {
                // A dropped transport reconnects from the cursor
                // (sleep, restart, or blip); anything else fails.
                if !error.contains("guest closed the mux session") {
                    return Err(error);
                }
                session.reconnect(&uds_path).await?;
            }
            Ok(None) => {
                let idle = session.last_rx().elapsed();
                if idle >= MUX_RECV_TIMEOUT {
                    session.reconnect(&uds_path).await?;
                } else if idle >= MUX_KEEPALIVE {
                    session.ping().await?;
                }
            }
            Ok(Some(frame)) => {
                if frame.kind == FrameKind::Data {
                    if frame.pane == pane {
                        stdout
                            .write_all(&frame.payload)
                            .await
                            .map_err(|e| format!("write mux stdout: {e}"))?;
                        stdout
                            .flush()
                            .await
                            .map_err(|e| format!("write mux stdout: {e}"))?;
                        session.ack(pane, frame.seq).await?;
                    }
                    continue;
                }
                if frame.kind != FrameKind::Control {
                    continue;
                }
                let msg = ControlMsg::decode(&frame.payload)
                    .map_err(|e| format!("decode mux control: {e}"))?;
                match msg {
                    ControlMsg::Resync { snapshot, .. } => {
                        stdout
                            .write_all(&snapshot.render())
                            .await
                            .map_err(|e| format!("write mux stdout: {e}"))?;
                        stdout
                            .flush()
                            .await
                            .map_err(|e| format!("write mux stdout: {e}"))?;
                    }
                    ControlMsg::ActivityUpdate { state, detail, .. }
                        if frame.pane == pane
                            && matches!(state, ActivityState::Done | ActivityState::Errored) =>
                    {
                        let code = detail
                            .strip_prefix("exit ")
                            .and_then(|code| code.parse::<i32>().ok())
                            .unwrap_or(if state == ActivityState::Done { 0 } else { 1 });
                        let _ = session.detach().await;
                        return Ok(MuxExit::Exited(code));
                    }
                    ControlMsg::ErrMsg { code, .. }
                        if frame.pane == pane && code == "no-such-pane" =>
                    {
                        return Ok(MuxExit::PaneGone);
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Windows has no vsock/UDS transport; the mux handle exists only
/// so cross-platform callers compile (it is never built —
/// [`MuxSession::connect`] always fails first).
#[cfg(windows)]
pub struct MuxSession {
    _private: (),
}

#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct MuxHelloParams {
    /// Client identity.
    pub client_id: String,
    /// Observer flag.
    pub read_only: bool,
    /// Client screen width.
    pub cols: u16,
    /// Client screen height.
    pub rows: u16,
    /// Pane to attach.
    pub pane: Option<u16>,
    /// Replay cursor, next expected generation.
    pub last_gen: u64,
    /// Replay cursor, next expected sequence.
    pub last_seq: u64,
}

#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct MuxWelcome {
    /// Broker slot token (hex).
    pub slot_token: String,
    /// Pane-membership epoch.
    pub membership_gen: u64,
    /// Existing pane ids.
    pub panes: Vec<u16>,
}

/// How a driven mux attach ended.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxExit {
    /// Host stdin hit EOF: panes survive.
    Detached,
    /// The pane exited with this code.
    Exited(i32),
    /// The pane is gone server-side.
    PaneGone,
}

#[cfg(windows)]
impl MuxSession {
    pub async fn connect(
        _uds_path: &Path,
        _timeout: Duration,
        _params: &MuxHelloParams,
    ) -> Result<(Self, MuxWelcome), String> {
        eprintln!("[runner] unsupported on Windows: vsock transport");
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub fn cursor(&self) -> (u64, u64) {
        (0, 0)
    }

    pub fn set_pane(&mut self, _pane: Option<u16>) {}

    pub async fn send_data(&mut self, _pane: u16, _bytes: &[u8]) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn send_resize(&mut self, _pane: u16, _c: u16, _r: u16) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn ack(&mut self, _pane: u16, _seq: u64) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn ping(&mut self) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn create_pane(
        &mut self,
        _c: u16,
        _r: u16,
        _a: Vec<String>,
        _cwd: String,
        _e: Vec<(String, String)>,
    ) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn create_pane_wait(
        &mut self,
        _c: u16,
        _r: u16,
        _a: Vec<String>,
        _cwd: String,
        _e: Vec<(String, String)>,
    ) -> Result<u16, String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn kill_pane(&mut self, _pane: u16) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn takeover(&mut self, _pane: u16) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn handoff(&mut self, _pane: u16) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn detach(&mut self) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn recv_frame(
        &mut self,
        _timeout: Duration,
    ) -> Result<Option<runner_guest_agent::mux::MuxFrame>, String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn suspend(&mut self) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn reconnect(&mut self, _uds_path: &Path) -> Result<MuxWelcome, String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }

    pub async fn close(&mut self) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }
}

/// Knobs for [`drive_mux_interactive`] (Windows stub shape).
#[cfg(windows)]
pub struct MuxDriveConfig {
    /// Pane under drive.
    pub pane: u16,
    /// Winch sizes.
    pub resize_rx: Option<tokio::sync::mpsc::UnboundedReceiver<(u16, u16)>>,
    /// Power transitions.
    pub power_rx: Option<tokio::sync::broadcast::Receiver<runner_core::power::PowerEvent>>,
    /// UDS path to re-dial on reconnect.
    pub uds_path: std::path::PathBuf,
    /// Per-leg poll quantum.
    pub poll: Duration,
    /// Whole-drive deadline.
    pub overall_timeout: Duration,
}

#[cfg(windows)]
pub async fn drive_mux_interactive<R, W>(
    _session: &mut MuxSession,
    _stdin: &mut R,
    _stdout: &mut W,
    _config: MuxDriveConfig,
) -> Result<MuxExit, String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    Err("unsupported on Windows: vsock transport".to_string())
}

/// Browser-facing mux command. The control plane forwards these
/// from POST bodies; the driver applies them on the guest session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxWebCommand {
    /// PTY input bytes (already decoded, size-capped by the caller).
    Input(Vec<u8>),
    /// Terminal size.
    Resize(u16, u16),
    /// Claim the writer lease.
    Takeover,
    /// Release the writer lease.
    Handoff,
    /// Leave the session. Guest panes keep running.
    Detach,
}

/// Browser-facing mux event. Payloads are standard base64 so the
/// SSE frame stays JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxWebEvent {
    /// Attach succeeded.
    Ready {
        /// Pane the browser is driving.
        pane: u16,
        /// Panes known at hello time (or the one just created).
        panes: Vec<u16>,
    },
    /// Raw PTY bytes.
    Data {
        /// Source pane.
        pane: u16,
        /// Ring sequence.
        seq: u64,
        /// Standard-base64 payload.
        data_b64: String,
    },
    /// Full screen redraw (`VtSnapshot::render`).
    Resync {
        /// Source pane.
        pane: u16,
        /// Snapshot sequence.
        seq: u64,
        /// Standard-base64 ANSI program.
        text_b64: String,
    },
    /// Activity heartbeat.
    Activity {
        /// Source pane.
        pane: u16,
        /// Snake-case activity name.
        state: String,
        /// Optional human detail.
        detail: Option<String>,
    },
    /// Pane process exited.
    Exited {
        /// Source pane.
        pane: u16,
        /// Process status.
        code: i32,
    },
    /// Guest no longer has this pane.
    PaneGone {
        /// Missing pane.
        pane: u16,
    },
    /// Driver or guest failure.
    Error {
        /// Human message. Never a keystroke log.
        message: String,
    },
}

/// `1..=512` on both axes, via the guest-agent PTY check.
pub fn validate_pty_dims(cols: u16, rows: u16) -> Result<(), String> {
    runner_guest_agent::validate_pty_spec(&runner_guest_agent::PtySpec { cols, rows })
}

/// Running-microvm vsock path for a web attach.
///
/// Uses [`crate::machine_runtime::MachineRuntime::microvm_attach_parts`]
/// so the microvm, `Running`, size, and `run/v.sock` checks stay in
/// one place. The exec request itself is unused: mux speaks frames,
/// not a one-shot `ExecRequest`.
pub fn resolve_mux_web_uds(
    runtime: &crate::machine_runtime::MachineRuntime,
    name: &str,
    cols: u16,
    rows: u16,
) -> Result<std::path::PathBuf, String> {
    validate_pty_dims(cols, rows)?;
    let (path, _) = runtime.microvm_attach_parts(
        name,
        "/bin/sh",
        runner_guest_agent::PtySpec { cols, rows },
        Duration::from_secs(1),
    )?;
    Ok(path)
}

#[cfg(unix)]
fn web_b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(unix)]
fn activity_label(state: runner_guest_agent::mux::ActivityState) -> String {
    match state {
        runner_guest_agent::mux::ActivityState::Idle => "idle",
        runner_guest_agent::mux::ActivityState::Working => "working",
        runner_guest_agent::mux::ActivityState::Blocked => "blocked",
        runner_guest_agent::mux::ActivityState::Done => "done",
        runner_guest_agent::mux::ActivityState::Errored => "errored",
    }
    .to_string()
}

#[cfg(unix)]
async fn resolve_web_pane(
    session: &mut MuxSession,
    hello: &MuxHelloParams,
    welcome: &MuxWelcome,
) -> Result<Option<u16>, String> {
    if let Some(requested) = hello.pane {
        if welcome.panes.contains(&requested) {
            return Ok(Some(requested));
        }
    }
    if let Some(first) = welcome.panes.first().copied() {
        return Ok(Some(first));
    }
    if hello.read_only {
        return Ok(None);
    }
    let pane = session
        .create_pane_wait(
            hello.cols,
            hello.rows,
            vec!["/bin/sh".to_string()],
            "/".to_string(),
            Vec::new(),
        )
        .await?;
    Ok(Some(pane))
}

/// Apply one guest frame. `Ok(true)` means the browser subscriber
/// is gone and the caller must detach.
#[cfg(unix)]
async fn publish_web_frame(
    session: &mut MuxSession,
    event_tx: &tokio::sync::mpsc::Sender<MuxWebEvent>,
    frame: runner_guest_agent::mux::MuxFrame,
) -> Result<bool, String> {
    use runner_guest_agent::mux::{ActivityState, ControlMsg, FrameKind};
    match frame.kind {
        FrameKind::Data => {
            session.ack(frame.pane, frame.seq).await?;
            let event = MuxWebEvent::Data {
                pane: frame.pane,
                seq: frame.seq,
                data_b64: web_b64(&frame.payload),
            };
            return Ok(event_tx.send(event).await.is_err());
        }
        FrameKind::Resize | FrameKind::Ack => return Ok(false),
        FrameKind::Control => {}
    }
    let msg = ControlMsg::decode(&frame.payload).map_err(|e| format!("decode mux control: {e}"))?;
    match msg {
        ControlMsg::Resync { pane, snapshot } => {
            let event = MuxWebEvent::Resync {
                pane,
                seq: snapshot.seq,
                text_b64: web_b64(&snapshot.render()),
            };
            Ok(event_tx.send(event).await.is_err())
        }
        ControlMsg::ActivityUpdate {
            pane,
            state,
            detail,
            ..
        } => {
            let shown = if detail.is_empty() {
                None
            } else {
                Some(detail.clone())
            };
            if event_tx
                .send(MuxWebEvent::Activity {
                    pane,
                    state: activity_label(state),
                    detail: shown,
                })
                .await
                .is_err()
            {
                return Ok(true);
            }
            if matches!(state, ActivityState::Done | ActivityState::Errored) {
                let code = detail
                    .strip_prefix("exit ")
                    .and_then(|code| code.parse::<i32>().ok())
                    .unwrap_or(if state == ActivityState::Done { 0 } else { 1 });
                return Ok(event_tx
                    .send(MuxWebEvent::Exited { pane, code })
                    .await
                    .is_err());
            }
            Ok(false)
        }
        ControlMsg::ErrMsg { code, .. } if code == "no-such-pane" => Ok(event_tx
            .send(MuxWebEvent::PaneGone { pane: frame.pane })
            .await
            .is_err()),
        ControlMsg::ErrMsg { message, .. } => {
            Ok(event_tx.send(MuxWebEvent::Error { message }).await.is_err())
        }
        _ => Ok(false),
    }
}

#[cfg(unix)]
async fn detach_web(session: &mut MuxSession) {
    let _ = session.detach().await;
    let _ = session.close().await;
}

/// Drive a browser mux attach.
///
/// Polls commands with `try_recv` and then `recv_frame` for 50ms.
/// `recv_frame` is never cancelled mid-header. A closed subscriber,
/// a dropped command channel, or `Detach` leaves guest panes running.
#[cfg(unix)]
pub async fn drive_mux_web(
    uds_path: std::path::PathBuf,
    hello: MuxHelloParams,
    mut cmd_rx: tokio::sync::mpsc::Receiver<MuxWebCommand>,
    event_tx: tokio::sync::mpsc::Sender<MuxWebEvent>,
) -> Result<(), String> {
    let (mut session, welcome) = MuxSession::connect(&uds_path, MUX_DIAL_TIMEOUT, &hello).await?;
    let Some(pane) = resolve_web_pane(&mut session, &hello, &welcome).await? else {
        return Err("read-only attach needs an existing pane".to_string());
    };
    session.set_pane(Some(pane));
    let panes = if welcome.panes.is_empty() {
        vec![pane]
    } else {
        welcome.panes
    };
    if event_tx
        .send(MuxWebEvent::Ready { pane, panes })
        .await
        .is_err()
    {
        detach_web(&mut session).await;
        return Ok(());
    }
    let mut last_ping = std::time::Instant::now();
    loop {
        if event_tx.is_closed() {
            detach_web(&mut session).await;
            return Ok(());
        }
        loop {
            match cmd_rx.try_recv() {
                Ok(MuxWebCommand::Detach) => {
                    detach_web(&mut session).await;
                    return Ok(());
                }
                Ok(MuxWebCommand::Input(bytes)) => session.send_data(pane, &bytes).await?,
                Ok(MuxWebCommand::Resize(cols, rows)) => {
                    session.send_resize(pane, cols, rows).await?
                }
                Ok(MuxWebCommand::Takeover) => session.takeover(pane).await?,
                Ok(MuxWebCommand::Handoff) => session.handoff(pane).await?,
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    detach_web(&mut session).await;
                    return Ok(());
                }
            }
        }
        match session.recv_frame(Duration::from_millis(50)).await {
            Ok(None) => {
                if session.last_rx().elapsed() >= MUX_KEEPALIVE
                    && last_ping.elapsed() >= MUX_KEEPALIVE
                {
                    session.ping().await?;
                    last_ping = std::time::Instant::now();
                }
            }
            Ok(Some(frame)) => {
                if publish_web_frame(&mut session, &event_tx, frame).await? {
                    detach_web(&mut session).await;
                    return Ok(());
                }
            }
            Err(message) => {
                detach_web(&mut session).await;
                return Err(message);
            }
        }
    }
}

/// Windows has no vsock. Callers surface this string as a transport error.
#[cfg(windows)]
pub async fn drive_mux_web(
    uds_path: std::path::PathBuf,
    hello: MuxHelloParams,
    cmd_rx: tokio::sync::mpsc::Receiver<MuxWebCommand>,
    event_tx: tokio::sync::mpsc::Sender<MuxWebEvent>,
) -> Result<(), String> {
    let _ = (uds_path, hello, cmd_rx, event_tx);
    Err("unsupported on Windows: vsock transport".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_dims_accept_1_to_512_and_reject_the_edges() {
        assert!(validate_pty_dims(1, 1).is_ok());
        assert!(validate_pty_dims(512, 512).is_ok());
        assert!(validate_pty_dims(80, 24).is_ok());
        let zero = validate_pty_dims(0, 24).unwrap_err();
        assert!(zero.contains("out of range"), "{zero}");
        let huge = validate_pty_dims(80, 513).unwrap_err();
        assert!(huge.contains("out of range"), "{huge}");
    }

    #[test]
    fn mux_web_event_names_its_payload() {
        let event = MuxWebEvent::Error {
            message: "nope".to_string(),
        };
        let rendered = format!("{event:?}");
        assert!(rendered.contains("nope"), "{rendered}");
        let ready = MuxWebEvent::Ready {
            pane: 1,
            panes: vec![1],
        };
        assert!(format!("{ready:?}").contains("Ready"), "{ready:?}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn drive_mux_web_is_unsupported_on_windows() {
        let (_cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(1);
        let (event_tx, _event_rx) = tokio::sync::mpsc::channel(1);
        let err = drive_mux_web(
            std::path::PathBuf::from("x"),
            MuxHelloParams {
                client_id: "web".to_string(),
                read_only: false,
                cols: 80,
                rows: 24,
                pane: None,
                last_gen: 0,
                last_seq: 0,
            },
            cmd_rx,
            event_tx,
        )
        .await
        .unwrap_err();
        assert_eq!(err, "unsupported on Windows: vsock transport");
    }

    /// Serializes the PTY tests: the persistent agent loop reaps
    /// with `waitpid(-1)`, which cannot tell its own zombies from
    /// a sibling test's still-unwaited PTY child (same rationale
    /// as the guest binary's `CHILD_TEST_MUTEX`). An async mutex:
    /// it is held across each whole test (tokio lint-clean,
    /// unlike a std mutex held across awaits).
    #[cfg(unix)]
    static CHILD_TEST_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn sample_request() -> ExecRequest {
        ExecRequest {
            pty: None,
            stdin_b64: None,
            argv: vec!["id".to_string()],
            cwd: "/".to_string(),
            env: Vec::new(),
            timeout_secs: 60,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
            stream_stdin: None,
            secret_proxy: None,
        }
    }

    #[tokio::test]
    async fn empty_argv_is_rejected_before_binding() {
        let dir = runner_core::test_support::TempDir::new("vsock-empty").unwrap();
        let path = dir.path().join("vsock.sock");
        let mut request = sample_request();
        request.argv.clear();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let msg = dispatch(&path, &request, Duration::from_secs(5), &mut out, &mut err)
            .await
            .unwrap_err();
        // The Windows stub refuses before argv validation runs.
        if cfg!(windows) {
            assert!(msg.contains("unsupported on Windows"), "error: {msg}");
        } else {
            assert!(msg.contains("no command"), "error: {msg}");
        }
        assert!(!path.exists());
    }

    fn sample_resume() -> runner_guest_agent::PostResume {
        runner_guest_agent::PostResume {
            kind: runner_guest_agent::POST_RESUME_KIND.to_string(),
            entropy_seed_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            resumed_at_unix: 1_700_000_000,
            vmgenid: None,
        }
    }

    /// Connect once the listener is accepting. `bind` publishes the
    /// socket path before `listen`, so `path.exists()` can be true
    /// while `connect` still returns `NotFound` or `ConnectionRefused`.
    #[cfg(unix)]
    fn connect_unix_retry(path: &Path) -> std::os::unix::net::UnixStream {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(stream) => return stream,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "connect {} timed out: {err}",
                        path.display()
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("connect {}: {err}", path.display()),
            }
        }
    }

    #[cfg(unix)]
    async fn connect_unix_retry_async(path: &Path) -> tokio::net::UnixStream {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match tokio::net::UnixStream::connect(path).await {
                Ok(stream) => return stream,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "connect {} timed out: {err}",
                        path.display()
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => panic!("connect {}: {err}", path.display()),
            }
        }
    }

    // Reseed roundtrip against a fake guest: the frame carries
    // the seed, the `0` ack lands, and the socket file is gone.
    #[cfg(unix)]
    #[tokio::test]
    async fn post_resume_roundtrip_acks_and_cleans_up() {
        use std::io::{BufRead, Write};
        let dir = runner_core::test_support::TempDir::new("vsock-reseed").unwrap();
        let path = dir.path().join("vsock.sock");
        let listen_path = guest_listen_path(&path);
        let send_path = path.clone();
        let send = tokio::spawn(async move {
            send_post_resume(&send_path, &sample_resume(), Duration::from_secs(10)).await
        });
        let dial_path = listen_path.clone();
        let guest = std::thread::spawn(move || {
            let stream = connect_unix_retry(&dial_path);
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let resume: runner_guest_agent::PostResume = serde_json::from_str(&line).unwrap();
            assert_eq!(resume.kind, runner_guest_agent::POST_RESUME_KIND);
            assert_eq!(resume.entropy_seed_b64, sample_resume().entropy_seed_b64);
            let ack = runner_guest_agent::encode_line(&ExecResult { exit_code: 0 }).unwrap();
            (&stream).write_all(ack.as_bytes()).unwrap();
        });
        send.await.unwrap().unwrap();
        guest.join().unwrap();
        assert!(!listen_path.exists(), "reseed must remove its socket");
    }

    // The reseed ack is strict: guest output before the result
    // frame, or a nonzero ack, fails the reseed closed.
    #[cfg(unix)]
    #[tokio::test]
    async fn post_resume_refuses_chunks_and_nonzero_acks() {
        use std::io::Write;
        for (tag, first_line) in [
            (
                "chunk",
                runner_guest_agent::encode_line(&ExecChunk {
                    stream: STREAM_STDOUT,
                    data_b64: "aGk=".to_string(),
                })
                .unwrap(),
            ),
            (
                "nonzero",
                runner_guest_agent::encode_line(&ExecResult { exit_code: 3 }).unwrap(),
            ),
        ] {
            let dir =
                runner_core::test_support::TempDir::new(&format!("vsock-reseed-{tag}")).unwrap();
            let path = dir.path().join("vsock.sock");
            let listen_path = guest_listen_path(&path);
            let send_path = path.clone();
            let send = tokio::spawn(async move {
                send_post_resume(&send_path, &sample_resume(), Duration::from_secs(10)).await
            });
            let dial_path = listen_path.clone();
            let guest = std::thread::spawn(move || {
                let stream = connect_unix_retry(&dial_path);
                (&stream).write_all(first_line.as_bytes()).unwrap();
                std::thread::sleep(Duration::from_millis(200));
            });
            let err = send.await.unwrap().unwrap_err();
            if tag == "chunk" {
                assert!(err.contains("ack"), "{tag}: {err}");
            } else {
                assert!(err.contains("refused"), "{tag}: {err}");
            }
            guest.join().unwrap();
            assert!(!listen_path.exists(), "{tag}: socket must be removed");
        }
    }

    #[tokio::test]
    async fn post_resume_times_out_without_guest() {
        let dir = runner_core::test_support::TempDir::new("vsock-reseed-absent").unwrap();
        let path = dir.path().join("vsock.sock");
        let err = send_post_resume(&path, &sample_resume(), Duration::from_secs(1))
            .await
            .unwrap_err();
        if cfg!(windows) {
            assert!(err.contains("unsupported on Windows"), "{err}");
        } else {
            assert!(err.contains("timed out"), "{err}");
        }
    }

    // Byte proxy against an echo guest: both directions relay
    // verbatim, FINs propagate, counts are exact.
    #[cfg(unix)]
    #[tokio::test]
    async fn proxy_relays_bytes_both_ways_with_counts() {
        use std::io::{Read, Write};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = runner_core::test_support::TempDir::new("vsock-proxy").unwrap();
        let path = dir.path().join("vsock.sock");
        let listen_path = guest_listen_path(&path);
        let connect_path = path.clone();
        let dialed = tokio::spawn(async move {
            VsockSession::connect(&connect_path, Duration::from_secs(10)).await
        });
        let dial_path = listen_path.clone();
        let guest = std::thread::spawn(move || {
            let mut stream = connect_unix_retry(&dial_path);
            let mut word = [0u8; 4];
            std::io::Read::read_exact(&mut stream, &mut word).unwrap();
            assert_eq!(&word, b"ping");
            stream.write_all(&word).unwrap();
            stream.flush().unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
        });
        let mut session = dialed.await.unwrap().unwrap();
        let (mut client, server) = tokio::io::duplex(1024);
        let proxied = tokio::spawn(async move { session.proxy(server).await });
        client.write_all(b"ping").await.unwrap();
        let mut back = [0u8; 4];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");
        client.shutdown().await.unwrap();
        let (from_guest, to_guest) = proxied.await.unwrap().unwrap();
        assert_eq!((from_guest, to_guest), (4, 4));
        guest.join().unwrap();
    }

    // Persistent session against a fake guest: two sequential
    // execs stream their chunks, the sentinel query parses, and
    // close removes the socket file.
    #[cfg(unix)]
    #[tokio::test]
    async fn session_serves_sequential_execs_and_status_query() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let dir = runner_core::test_support::TempDir::new("vsock-session").unwrap();
        let path = dir.path().join("vsock.sock");
        let listen_path = guest_listen_path(&path);
        let dial_path = listen_path.clone();
        let dialed =
            tokio::spawn(
                async move { VsockSession::connect(&path, Duration::from_secs(10)).await },
            );
        // Dial until the listener is accepting. The socket path can
        // appear before `listen`, so a single connect after `exists`
        // can still see `ConnectionRefused`.
        let guest = connect_unix_retry_async(&dial_path).await;
        let (guest_reader, mut guest_writer) = guest.into_split();
        let mut guest_lines = tokio::io::BufReader::new(guest_reader).lines();
        let mut session = dialed.await.unwrap().unwrap();

        // Fake guest: answer two execs plus one sentinel query.
        let guest_task = tokio::spawn(async move {
            use base64::Engine;
            for _ in 0..3 {
                let line = guest_lines.next_line().await.unwrap().unwrap();
                let request: ExecRequest = serde_json::from_str(line.trim()).unwrap();
                assert_eq!(request.keep_alive, Some(true));
                let payload = if request
                    .argv
                    .first()
                    .is_some_and(|argv0| argv0 == runner_guest_agent::SERVICE_STATUS_SENTINEL)
                {
                    let statuses = vec![runner_guest_agent::GuestServiceStatus {
                        name: "svc".to_string(),
                        pid: 4242,
                        running: true,
                        exit_code: None,
                    }];
                    serde_json::to_vec(&statuses).unwrap()
                } else {
                    b"guest-out".to_vec()
                };
                let chunk = runner_guest_agent::ExecChunk {
                    stream: runner_guest_agent::STREAM_STDOUT,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(&payload),
                };
                guest_writer
                    .write_all(encode_line(&chunk).unwrap().as_bytes())
                    .await
                    .unwrap();
                let result = runner_guest_agent::ExecResult { exit_code: 0 };
                guest_writer
                    .write_all(encode_line(&result).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });

        for _ in 0..2 {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = session
                .exec(
                    &sample_request(),
                    Duration::from_secs(10),
                    &mut out,
                    &mut err,
                )
                .await
                .unwrap();
            assert_eq!(code, 0);
            assert_eq!(out, b"guest-out");
            assert!(err.is_empty());
        }
        let statuses = session
            .query_services(Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].name, "svc");
        assert_eq!(statuses[0].pid, 4242);
        guest_task.await.unwrap();
        session.close().await.unwrap();
        assert!(!listen_path.exists());
        // Exec after close fails closed instead of writing a dead stream.
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert!(session
            .exec(
                &sample_request(),
                Duration::from_secs(1),
                &mut out,
                &mut err
            )
            .await
            .is_err());
    }

    /// Bind a session with the REAL guest agent thread on the other
    /// end (not a fake guest): returns the session, the agent join
    /// handle, and the listener path. The caller picks the guest
    /// entry point (`run_agent` for one shot, the persistent loop
    /// for reuse).
    #[cfg(unix)]
    async fn connected_session_with<F, T>(
        path: &Path,
        guest_entry: F,
    ) -> (VsockSession, std::thread::JoinHandle<T>, PathBuf)
    where
        F: FnOnce(std::os::unix::net::UnixStream) -> T + Send + 'static,
        T: Send + 'static,
    {
        let listen_path = guest_listen_path(path);
        let dial_path = listen_path.clone();
        let connect_path = path.to_path_buf();
        let dialed = tokio::spawn(async move {
            VsockSession::connect(&connect_path, Duration::from_secs(10)).await
        });
        let guest = std::thread::spawn(move || {
            let stream = connect_unix_retry(&dial_path);
            guest_entry(stream)
        });
        let session = dialed.await.unwrap().unwrap();
        (session, guest, listen_path)
    }

    #[cfg(unix)]
    async fn connected_session(
        path: &Path,
    ) -> (
        VsockSession,
        std::thread::JoinHandle<Result<runner_guest_agent::AgentSession, String>>,
        PathBuf,
    ) {
        connected_session_with(path, runner_guest_agent::run_agent).await
    }

    #[cfg(unix)]
    fn pty_request() -> ExecRequest {
        ExecRequest {
            pty: Some(runner_guest_agent::PtySpec { cols: 80, rows: 24 }),
            stdin_b64: None,
            argv: vec!["head".to_string(), "-c".to_string(), "5".to_string()],
            cwd: "/".to_string(),
            env: Vec::new(),
            timeout_secs: 10,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
            stream_stdin: None,
            secret_proxy: None,
        }
    }

    // Full PTY roundtrip against the real guest agent: mid-session
    // stdin unblocks `head -c 5` (it cannot exit without our five
    // bytes), merged output streams back chunk by chunk, and the
    // result + end marker leave the session reusable.
    #[cfg(unix)]
    #[tokio::test]
    async fn pty_stream_roundtrips_stdin_and_exit_code() {
        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-pty").unwrap();
        let path = dir.path().join("vsock.sock");
        let (mut session, guest, listen_path) = connected_session(&path).await;

        // Validation precedes any guest traffic.
        assert!(session.open_pty_stream(&sample_request()).await.is_err());
        let mut no_argv = pty_request();
        no_argv.argv.clear();
        assert!(session.open_pty_stream(&no_argv).await.is_err());

        let mut stream = session.open_pty_stream(&pty_request()).await.unwrap();
        assert!(stream.resize(0, 24).await.is_err());
        // Canonical-mode line discipline: the newline delivers
        // the line; `head -c 5` eats "hello" and exits.
        stream.write_stdin(b"hello\n").await.unwrap();
        stream.resize(100, 30).await.unwrap();
        // Manual drain: chunk boundaries are timing-shaped, so the
        // assertion rides the concatenation (PTY echo and/or head's
        // own stdout — either way our bytes came back).
        let mut output = Vec::new();
        let mut chunks = 0;
        while let Some(chunk) = stream.next_chunk(Duration::from_secs(10)).await.unwrap() {
            output.extend_from_slice(&chunk);
            chunks += 1;
        }
        assert!(chunks >= 1, "expected at least one output chunk");
        assert!(
            String::from_utf8_lossy(&output).contains("hello"),
            "output: {output:?}"
        );
        assert_eq!(stream.exit_code(), Some(0));
        // Drained streams stay drained; writes refuse after result.
        assert!(stream
            .next_chunk(Duration::from_secs(1))
            .await
            .unwrap()
            .is_none());
        assert!(stream.write_stdin(b"x").await.is_err());
        assert!(stream.resize(80, 24).await.is_err());
        // The stream borrow ends here (NLL); the session is reusable.
        session.close().await.unwrap();
        assert!(!listen_path.exists());
        assert_eq!(
            guest.join().unwrap().unwrap(),
            runner_guest_agent::AgentSession::Executed
        );
    }

    // `finish` drains to the exit code in one call (second guest:
    // `run_agent` serves one request per stream by design).
    #[cfg(unix)]
    #[tokio::test]
    async fn pty_stream_finish_returns_exit_code() {
        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-pty-finish").unwrap();
        let path = dir.path().join("vsock.sock");
        let (mut session, guest, listen_path) = connected_session(&path).await;
        let mut stream = session.open_pty_stream(&pty_request()).await.unwrap();
        // Canonical-mode line discipline needs the newline to
        // deliver the line to `head -c 5`.
        stream.write_stdin(b"hello\n").await.unwrap();
        assert_eq!(stream.finish(Duration::from_secs(10)).await.unwrap(), 0);
        drop(session);
        // Dropping the session removes the socket file (Drop guard).
        assert!(!listen_path.exists());
        assert_eq!(
            guest.join().unwrap().unwrap(),
            runner_guest_agent::AgentSession::Executed
        );
    }

    // Non-streaming PTY execs leave the stream immediately reusable:
    // no guest stdin pump parks, so no end marker is needed between
    // a PTY exec and the next command. Runs against the real
    // persistent agent loop (single-shot `run_agent` exits after
    // one request by design, so reuse needs the loop entry).
    #[cfg(unix)]
    #[tokio::test]
    async fn session_reuses_stream_after_non_streaming_pty_exec() {
        use base64::Engine;

        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-pty-reuse").unwrap();
        let path = dir.path().join("vsock.sock");
        let (mut session, guest, listen_path) =
            connected_session_with(&path, runner_guest_agent::run_persistent_agent_loop).await;

        // Streaming requests refuse outside open_pty_stream (before
        // any guest traffic).
        let mut streaming = sample_request();
        streaming.stream_stdin = Some(true);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let msg = session
            .exec(&streaming, Duration::from_secs(5), &mut out, &mut err)
            .await
            .unwrap_err();
        assert!(msg.contains("open_pty_stream"), "{msg}");

        // First: PTY exec with up-front stdin (non-streaming).
        let mut pty = pty_request();
        assert!(pty.stream_stdin.is_none());
        pty.stdin_b64 = Some(base64::engine::general_purpose::STANDARD.encode(b"hello\n"));
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = session
            .exec(&pty, Duration::from_secs(10), &mut out, &mut err)
            .await
            .unwrap();
        assert_eq!(code, 0);
        assert!(
            String::from_utf8_lossy(&out).contains("hello"),
            "output: {out:?}"
        );

        // Second exec on the same stream: no deadlock, no marker.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = session
            .exec(
                &sample_request(),
                Duration::from_secs(10),
                &mut out,
                &mut err,
            )
            .await
            .unwrap();
        assert_eq!(code, 0);
        session.close().await.unwrap();
        assert!(!listen_path.exists());
        guest.join().unwrap().unwrap();
    }

    // Interactive driver against the real persistent agent loop:
    // duplex stdin unblocks `head -c 5`, a queued resize lands
    // mid-session, and streamed echo reaches the output writer.
    #[cfg(unix)]
    #[tokio::test]
    async fn interactive_driver_forwards_stdin_streams_output_and_resizes() {
        use tokio::io::AsyncWriteExt;

        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-pty-drive").unwrap();
        let path = dir.path().join("vsock.sock");
        let (mut session, guest, listen_path) =
            connected_session_with(&path, runner_guest_agent::run_persistent_agent_loop).await;
        let (mut stdin_w, mut stdin_r) = tokio::io::duplex(64);
        stdin_w.write_all(b"hello\n").await.unwrap();
        drop(stdin_w);
        let (resize_tx, resize_rx) = tokio::sync::mpsc::unbounded_channel();
        resize_tx.send((100, 30)).unwrap();
        let mut out = Vec::new();
        // The stream borrow ends with this block so the session
        // can close below.
        let code = {
            let mut stream = session.open_pty_stream(&pty_request()).await.unwrap();
            drive_pty_stream_interactive(
                &mut stream,
                &mut stdin_r,
                &mut out,
                Some(resize_rx),
                Duration::from_millis(25),
                Duration::from_secs(30),
            )
            .await
            .unwrap()
        };
        assert_eq!(code, 0);
        assert!(
            String::from_utf8_lossy(&out).contains("hello"),
            "output: {out:?}"
        );
        session.close().await.unwrap();
        assert!(!listen_path.exists());
        guest.join().unwrap().unwrap();
    }

    // Overall deadline fires when the guest never exits (the
    // per-chunk timeout alone would spin idle laps forever).
    #[cfg(unix)]
    #[tokio::test]
    async fn interactive_driver_times_out_when_guest_never_exits() {
        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-pty-timeout").unwrap();
        let path = dir.path().join("vsock.sock");
        let (mut session, guest, _listen) =
            connected_session_with(&path, runner_guest_agent::run_persistent_agent_loop).await;
        let mut request = pty_request();
        // `sleep` ignores stdin: no result frame ever arrives,
        // and the guest-side timeout reaps it after teardown.
        request.argv = vec!["sleep".to_string(), "30".to_string()];
        request.timeout_secs = 2;
        let (_stdin_w, mut stdin_r) = tokio::io::duplex(64);
        let mut out = Vec::new();
        // The stream borrow ends with this block so the session
        // can close below.
        let err = {
            let mut stream = session.open_pty_stream(&request).await.unwrap();
            drive_pty_stream_interactive(
                &mut stream,
                &mut stdin_r,
                &mut out,
                None,
                Duration::from_millis(10),
                Duration::from_millis(300),
            )
            .await
            .unwrap_err()
        };
        assert!(err.contains("timed out"), "{err}");
        session.close().await.unwrap();
        // Teardown races the guest's own timeout kill: the loop
        // may report the kill or a closed-socket send — either
        // way the thread must come home.
        let _outcome = guest.join().unwrap();
    }

    // -- mux/v1 client --------------------------------------------------------

    #[cfg(unix)]
    fn mux_params(client_id: &str) -> MuxHelloParams {
        MuxHelloParams {
            client_id: client_id.to_string(),
            read_only: false,
            cols: 80,
            rows: 24,
            pane: None,
            last_gen: 0,
            last_seq: 0,
        }
    }

    /// Bind a mux session with the REAL guest agent thread on the
    /// other end (the persistent loop serves mux hellos): returns
    /// the session, greeting, agent join handle, and uds path.
    #[cfg(unix)]
    async fn connected_mux(
        path: &Path,
        params: &MuxHelloParams,
    ) -> (
        MuxSession,
        MuxWelcome,
        std::thread::JoinHandle<Result<(), String>>,
    ) {
        let guest = spawn_guest_dialer(guest_listen_path(path));
        let (session, welcome) = MuxSession::connect(path, Duration::from_secs(10), params)
            .await
            .unwrap();
        (session, welcome, guest)
    }

    /// Dial `listen_path` once bound and serve one mux-capable agent
    /// loop on the connection (mirrors the in-guest dial-out).
    #[cfg(unix)]
    fn spawn_guest_dialer(listen_path: PathBuf) -> std::thread::JoinHandle<Result<(), String>> {
        std::thread::spawn(move || {
            let stream = connect_unix_retry(&listen_path);
            runner_guest_agent::run_persistent_agent_loop(stream)
        })
    }

    /// Collect frames until `done` (10 s budget each).
    #[cfg(unix)]
    async fn collect_until(
        session: &mut MuxSession,
        mut done: impl FnMut(&runner_guest_agent::mux::MuxFrame) -> bool,
    ) -> Vec<runner_guest_agent::mux::MuxFrame> {
        let mut frames = Vec::new();
        for _ in 0..200 {
            let frame = session
                .recv_frame(Duration::from_secs(10))
                .await
                .unwrap()
                .expect("guest went quiet mid-test");
            let stop = done(&frame);
            frames.push(frame);
            if stop {
                break;
            }
        }
        frames
    }

    // Hello, spawn, streamed output, verified exit, detach — against
    // the real guest agent over UDS.
    #[cfg(unix)]
    #[tokio::test]
    async fn mux_session_hello_create_echo_detach() {
        use runner_guest_agent::mux::{ActivityState, ControlMsg, FrameKind};
        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-mux-e2e").unwrap();
        let path = dir.path().join("mux.sock");
        let (mut session, welcome, guest) = connected_mux(&path, &mux_params("mux-t1")).await;
        assert_eq!(welcome.slot_token.len(), 32);
        session
            .create_pane(
                80,
                24,
                vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "printf hi; exit 3".to_string(),
                ],
                "/".to_string(),
                Vec::new(),
            )
            .await
            .unwrap();
        let frames = collect_until(&mut session, |frame| {
            frame.kind == FrameKind::Control
                && matches!(
                    ControlMsg::decode(&frame.payload),
                    Ok(ControlMsg::ActivityUpdate { detail, .. }) if detail == "exit 3"
                )
        })
        .await;
        // Create resyncs, output streams, the exit broadcasts.
        assert!(matches!(
            ControlMsg::decode(&frames[0].payload).unwrap(),
            ControlMsg::Resync { .. }
        ));
        let data: Vec<u8> = frames
            .iter()
            .filter(|frame| frame.kind == FrameKind::Data)
            .flat_map(|frame| frame.payload.clone())
            .collect();
        assert_eq!(data, b"hi");
        let last = ControlMsg::decode(&frames.last().unwrap().payload).unwrap();
        assert!(matches!(
            last,
            ControlMsg::ActivityUpdate {
                state: ActivityState::Errored,
                ..
            }
        ));
        assert!(session.cursor().1 > 0);
        session.detach().await.unwrap();
        session.close().await.unwrap();
        guest.join().unwrap().unwrap();
    }

    // Reconnect with a stale cursor replays the journal (no gaps);
    // the slot token rotates on re-hello.
    #[cfg(unix)]
    #[tokio::test]
    async fn mux_session_reconnect_replays_from_stale_cursor() {
        use runner_guest_agent::mux::{ControlMsg, FrameKind};
        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-mux-re").unwrap();
        let path = dir.path().join("mux.sock");
        let (mut session, welcome, guest) = connected_mux(&path, &mux_params("mux-t2")).await;
        session
            .create_pane(
                80,
                24,
                vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "printf hello; sleep 30".to_string(),
                ],
                "/".to_string(),
                Vec::new(),
            )
            .await
            .unwrap();
        let mut pane = None;
        let frames = collect_until(&mut session, |frame| frame.kind == FrameKind::Data).await;
        for frame in &frames {
            if let Ok(ControlMsg::Resync { pane: id, .. }) = ControlMsg::decode(&frame.payload) {
                pane = Some(id);
            }
        }
        let pane = pane.expect("create resyncs a pane id");
        assert_eq!(frames.last().unwrap().payload, b"hello");
        // Drop the transport; the guest thread ends on EOF.
        session.suspend().await.unwrap();
        guest.join().unwrap().unwrap();
        // Re-dial and re-hello stale on the same pane: the
        // journal replays (a lobby hello would attach nothing).
        let guest2 = spawn_guest_dialer(guest_listen_path(&path));
        let mut rejoin = mux_params("mux-t2");
        rejoin.pane = Some(pane);
        let (mut session2, welcome2) = MuxSession::connect(&path, Duration::from_secs(10), &rejoin)
            .await
            .unwrap();
        assert_ne!(welcome.slot_token, welcome2.slot_token);
        assert!(welcome2.panes.contains(&pane));
        let replay = session2
            .recv_frame(Duration::from_secs(10))
            .await
            .unwrap()
            .expect("replay must arrive");
        assert_eq!(replay.kind, FrameKind::Data);
        assert_eq!(replay.payload, b"hello");
        session2.kill_pane(pane).await.unwrap();
        session2.close().await.unwrap();
        session.close().await.unwrap();
        guest2.join().unwrap().unwrap();
    }

    // A resize applies server-side and redraws the client.
    #[cfg(unix)]
    #[tokio::test]
    async fn mux_session_resize_applies_and_resyncs() {
        use runner_guest_agent::mux::{ControlMsg, FrameKind};
        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-mux-rsz").unwrap();
        let path = dir.path().join("mux.sock");
        let (mut session, _, guest) = connected_mux(&path, &mux_params("mux-t6")).await;
        session
            .create_pane(
                80,
                24,
                vec!["sh".to_string(), "-c".to_string(), "sleep 30".to_string()],
                "/".to_string(),
                Vec::new(),
            )
            .await
            .unwrap();
        let mut pane = None;
        collect_until(&mut session, |frame| {
            if let Ok(ControlMsg::Resync { pane: id, .. }) = ControlMsg::decode(&frame.payload) {
                pane = Some(id);
                return true;
            }
            false
        })
        .await;
        let pane = pane.unwrap();
        session.send_resize(pane, 100, 30).await.unwrap();
        let mut dims = None;
        collect_until(&mut session, |frame| {
            if frame.kind == FrameKind::Control {
                if let Ok(ControlMsg::Resync { snapshot, .. }) = ControlMsg::decode(&frame.payload)
                {
                    dims = Some((snapshot.cols, snapshot.rows));
                    return true;
                }
            }
            false
        })
        .await;
        assert_eq!(dims, Some((100, 30)));
        session.kill_pane(pane).await.unwrap();
        session.close().await.unwrap();
        guest.join().unwrap().unwrap();
    }

    // Stdin EOF detaches the driven session (panes survive).
    #[cfg(unix)]
    #[tokio::test]
    async fn drive_mux_interactive_detaches_on_stdin_eof() {
        use runner_guest_agent::mux::ControlMsg;
        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-mux-det").unwrap();
        let path = dir.path().join("mux.sock");
        let (mut session, _, guest) = connected_mux(&path, &mux_params("mux-t3")).await;
        session
            .create_pane(
                80,
                24,
                vec!["sh".to_string(), "-c".to_string(), "sleep 30".to_string()],
                "/".to_string(),
                Vec::new(),
            )
            .await
            .unwrap();
        let mut pane = None;
        collect_until(&mut session, |frame| {
            if let Ok(ControlMsg::Resync { pane: id, .. }) = ControlMsg::decode(&frame.payload) {
                pane = Some(id);
                return true;
            }
            false
        })
        .await;
        let mut stdin = tokio::io::empty();
        let mut stdout = Vec::new();
        let exit = drive_mux_interactive(
            &mut session,
            &mut stdin,
            &mut stdout,
            MuxDriveConfig {
                pane: pane.unwrap(),
                resize_rx: None,
                power_rx: None,
                uds_path: path.clone(),
                poll: Duration::from_millis(50),
                overall_timeout: Duration::from_secs(30),
            },
        )
        .await
        .unwrap();
        assert_eq!(exit, MuxExit::Detached);
        session.kill_pane(pane.unwrap()).await.unwrap();
        session.close().await.unwrap();
        guest.join().unwrap().unwrap();
    }

    // A pane exit surfaces its code through the driver.
    #[cfg(unix)]
    #[tokio::test]
    async fn drive_mux_interactive_reports_pane_exit() {
        use runner_guest_agent::mux::ControlMsg;
        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-mux-exit").unwrap();
        let path = dir.path().join("mux.sock");
        let (mut session, _, guest) = connected_mux(&path, &mux_params("mux-t4")).await;
        session
            .create_pane(
                80,
                24,
                vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "printf hi; exit 3".to_string(),
                ],
                "/".to_string(),
                Vec::new(),
            )
            .await
            .unwrap();
        let mut pane = None;
        collect_until(&mut session, |frame| {
            if let Ok(ControlMsg::Resync { pane: id, .. }) = ControlMsg::decode(&frame.payload) {
                pane = Some(id);
                return true;
            }
            false
        })
        .await;
        let (_stdin_w, mut stdin_r) = tokio::io::duplex(64);
        let mut stdout = Vec::new();
        let exit = drive_mux_interactive(
            &mut session,
            &mut stdin_r,
            &mut stdout,
            MuxDriveConfig {
                pane: pane.unwrap(),
                resize_rx: None,
                power_rx: None,
                uds_path: path.clone(),
                poll: Duration::from_millis(50),
                overall_timeout: Duration::from_secs(30),
            },
        )
        .await
        .unwrap();
        assert_eq!(exit, MuxExit::Exited(3));
        assert!(stdout.windows(2).any(|window| window == b"hi"));
        session.close().await.unwrap();
        guest.join().unwrap().unwrap();
    }

    // Sleep suspends the transport; resume reconnects and the pane
    // continues (output and exit both land).
    #[cfg(unix)]
    #[tokio::test]
    async fn drive_mux_interactive_survives_sleep_resume() {
        use runner_core::power::PowerEvent;
        use runner_guest_agent::mux::ControlMsg;
        let _guard = CHILD_TEST_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("vsock-mux-slp").unwrap();
        let path = dir.path().join("mux.sock");
        let (mut session, _, guest) = connected_mux(&path, &mux_params("mux-t5")).await;
        session
            .create_pane(
                80,
                24,
                vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "sleep 2; printf woke; exit 7".to_string(),
                ],
                "/".to_string(),
                Vec::new(),
            )
            .await
            .unwrap();
        let mut pane = None;
        collect_until(&mut session, |frame| {
            if let Ok(ControlMsg::Resync { pane: id, .. }) = ControlMsg::decode(&frame.payload) {
                pane = Some(id);
                return true;
            }
            false
        })
        .await;
        let (power_tx, power_rx) = tokio::sync::broadcast::channel::<PowerEvent>(8);
        let dial_path = guest_listen_path(&path);
        let sender = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            power_tx
                .send(PowerEvent::PreparingSleep { delay_ms: 0 })
                .unwrap();
            // Wait for the suspend to free the path, so the dialer
            // can only observe the rebound listener (connecting to
            // the stale file would refuse).
            while dial_path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let guest2 = spawn_guest_dialer(dial_path);
            tokio::time::sleep(Duration::from_millis(300)).await;
            power_tx.send(PowerEvent::Resumed).unwrap();
            guest2
        });
        let (_stdin_w, mut stdin_r) = tokio::io::duplex(64);
        let mut stdout = Vec::new();
        let exit = drive_mux_interactive(
            &mut session,
            &mut stdin_r,
            &mut stdout,
            MuxDriveConfig {
                pane: pane.unwrap(),
                resize_rx: None,
                power_rx: Some(power_rx),
                uds_path: path.clone(),
                poll: Duration::from_millis(50),
                overall_timeout: Duration::from_secs(30),
            },
        )
        .await
        .unwrap();
        let guest2 = sender.await.unwrap();
        assert_eq!(exit, MuxExit::Exited(7));
        assert!(stdout.windows(4).any(|window| window == b"woke"));
        session.close().await.unwrap();
        guest.join().unwrap().unwrap();
        guest2.join().unwrap().unwrap();
    }

    // A newline-free guest flood must fail at MAX_LINE_BYTES, not
    // after buffering it all: an unbounded reader would hang here
    // (and surface the session timeout instead of the oversize).
    #[cfg(unix)]
    #[tokio::test]
    async fn run_session_fails_closed_on_newline_free_flood() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let (host, guest) = tokio::net::UnixStream::pair().unwrap();
        let (guest_reader, mut guest_writer) = guest.into_split();
        tokio::spawn(async move {
            let mut guest_reader = tokio::io::BufReader::new(guest_reader);
            let mut request = String::new();
            guest_reader.read_line(&mut request).await.unwrap();
            let flood = vec![b'a'; 64 * 1024];
            loop {
                if guest_writer.write_all(&flood).await.is_err() {
                    break;
                }
            }
        });
        let (reader, writer) = host.into_split();
        let mut reader = tokio::io::BufReader::new(reader);
        let mut writer = writer;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let err = run_session(
            &mut reader,
            &mut writer,
            &sample_request(),
            Duration::from_secs(10),
            &mut stdout,
            &mut stderr,
        )
        .await
        .unwrap_err();
        assert_eq!(err, "guest sent an oversized protocol line");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_stream_fails_closed_on_newline_free_flood() {
        use tokio::io::AsyncWriteExt;
        let (host, guest) = tokio::net::UnixStream::pair().unwrap();
        let (guest_reader, mut guest_writer) = guest.into_split();
        drop(guest_reader);
        tokio::spawn(async move {
            let flood = vec![b'a'; 64 * 1024];
            loop {
                if guest_writer.write_all(&flood).await.is_err() {
                    break;
                }
            }
        });
        let (reader, writer) = host.into_split();
        let mut reader = tokio::io::BufReader::new(reader);
        let mut writer = writer;
        let mut stream = PtyStream {
            reader: &mut reader,
            writer: &mut writer,
            exit_code: None,
        };
        let err = stream
            .next_chunk(Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(err, "guest sent an oversized protocol line");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_vsock_listener_refuses_links_and_dirs() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let dir = runner_core::test_support::TempDir::new("vsock-bind-guard").unwrap();
        // A symlink at the path fails closed and stays linked.
        let target = dir.path().join("target.sock");
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = bind_vsock_listener(&link).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "refused bind unlinked the symlink"
        );
        // A symlinked parent fails closed.
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link_parent = dir.path().join("linkparent");
        std::os::unix::fs::symlink(&real, &link_parent).unwrap();
        let err = bind_vsock_listener(&link_parent.join("runner.sock")).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        // A directory at the path fails closed.
        let occupied = dir.path().join("occupied.sock");
        std::fs::create_dir(&occupied).unwrap();
        let err = bind_vsock_listener(&occupied).unwrap_err();
        assert!(err.contains("directory"), "{err}");
        // A stale regular file is replaced by a 0o600 socket.
        let stale = dir.path().join("stale.sock");
        std::fs::write(&stale, b"stale").unwrap();
        let listener = bind_vsock_listener(&stale).unwrap();
        let mode = std::fs::metadata(&stale).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode is {mode:o}");
        assert!(
            std::fs::symlink_metadata(&stale)
                .unwrap()
                .file_type()
                .is_socket(),
            "expected a bound socket at the stale path"
        );
        drop(listener);
    }
}

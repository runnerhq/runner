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
    let _ = std::fs::remove_file(uds_path);
    let listener = tokio::net::UnixListener::bind(uds_path)
        .map_err(|e| format!("bind {}: {e}", uds_path.display()))?;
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

    let mut lines = reader.lines();
    let session = async {
        loop {
            let line = lines
                .next_line()
                .await
                .map_err(|e| format!("read guest output: {e}"))?
                .ok_or_else(|| "guest disconnected before sending a result".to_string())?;
            if line.len() > MAX_LINE_BYTES {
                return Err("guest sent an oversized protocol line".to_string());
            }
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
        let _ = std::fs::remove_file(&listen_path);
        let listener = tokio::net::UnixListener::bind(&listen_path)
            .map_err(|e| format!("bind {}: {e}", listen_path.display()))?;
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
        let mut line = String::new();
        let n = tokio::time::timeout(timeout, self.reader.read_line(&mut line))
            .await
            .map_err(|_| {
                format!(
                    "pty stream timed out after {}s waiting for the guest",
                    timeout.as_secs()
                )
            })?
            .map_err(|e| format!("read pty output: {e}"))?;
        if n == 0 {
            return Err("guest disconnected before sending a result".to_string());
        }
        if line.len() > MAX_LINE_BYTES {
            return Err("guest sent an oversized protocol line".to_string());
        }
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

#[cfg(test)]
mod tests {
    use super::*;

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
        // Wait for the listener before the fake guest dials.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !listen_path.exists() {
            assert!(std::time::Instant::now() < deadline, "listener never bound");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let guest = tokio::net::UnixStream::connect(&dial_path).await.unwrap();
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
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !listen_path.exists() {
            assert!(std::time::Instant::now() < deadline, "listener never bound");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let guest = std::thread::spawn(move || {
            let stream = std::os::unix::net::UnixStream::connect(&dial_path).unwrap();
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
}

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
    decode_line, encode_line, ExecChunk, ExecResult, STREAM_STDERR, STREAM_STDOUT,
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
        let (reader, writer) = self.halves()?;
        let mut live = request.clone();
        live.keep_alive = Some(true);
        run_session(reader, writer, &live, timeout, stdout, stderr).await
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

    pub async fn close(&mut self) -> Result<(), String> {
        Err("unsupported on Windows: vsock transport".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

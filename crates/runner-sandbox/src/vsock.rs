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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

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
    let (reader, mut writer) = stream.into_split();
    writer
        .write_all(encode_line(request)?.as_bytes())
        .await
        .map_err(|e| format!("send exec request: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("send exec request: {e}"))?;

    let mut lines = tokio::io::BufReader::new(reader).lines();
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> ExecRequest {
        ExecRequest {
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
}

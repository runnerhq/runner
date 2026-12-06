//! One-shot loopback HTTP stub for client tests (std only, no deps).
//! Serves exactly one response, then exits. Never blocks longer than the
//! client's own timeout: reads headers only, ignores any body.

use std::io::{Read, Write};
use std::net::TcpListener;

/// Serve one fixed response; returns the base URL (no trailing path).
/// `headers` are extra `Name: value` lines (status line + content-length
/// are automatic).
/// Serializes proxy-env-mutating tests against every loopback
/// stub in this binary: a test that sets bogus proxy env must
/// never overlap a stub request.
pub static PROXY_ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn serve_once(
    status: u16,
    reason: &'static str,
    headers: &'static [(&'static str, &'static str)],
    body: &'static str,
) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("stub bind");
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();
        // Drain headers (single read suffices for small test requests).
        let mut buf = [0u8; 65536];
        let mut seen = 0;
        loop {
            match stream.read(&mut buf[seen..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    seen += n;
                    if seen >= 4 && buf[..seen].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if seen == buf.len() {
                        break;
                    }
                }
            }
        }
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("Connection: close\r\n\r\n");
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body.as_bytes());
        let _ = stream.flush();
    });
    (base, handle)
}

/// Serve one success response and keep the raw request, including the body.
pub fn serve_capture() -> (
    String,
    std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("stub bind");
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let slot = std::sync::Arc::clone(&captured);
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if std::time::Instant::now() > deadline {
                break;
            }
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if request_complete(&buf) {
                        break;
                    }
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    if request_complete(&buf) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if let Ok(mut guard) = slot.lock() {
            *guard = buf;
        }
        let resp = b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp);
        let _ = stream.flush();
    });
    (base, captured, handle)
}

fn request_complete(buf: &[u8]) -> bool {
    let Some(header_end) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let Some(length) = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {
            value.trim().parse::<usize>().ok()
        } else {
            None
        }
    }) else {
        return true;
    };
    buf.len() >= header_end + 4 + length
}

/// Body after the header block. Empty when the request never completed.
pub fn request_body(raw: &[u8]) -> &[u8] {
    raw.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| &raw[index + 4..])
        .unwrap_or(raw)
}

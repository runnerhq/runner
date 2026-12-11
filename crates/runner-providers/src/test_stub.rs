//! One-shot loopback HTTP stub for client tests (std only, no deps).
//! Serves exactly one response, then exits. Never blocks longer than the
//! client's own timeout: reads the request, then answers.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Serializes proxy-env-mutating tests against every loopback
/// stub in this binary: a test that sets bogus proxy env must
/// never overlap a stub request.
pub static PROXY_ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const READ_BUDGET: Duration = Duration::from_secs(5);

/// Read one HTTP request in blocking mode until the headers, and any
/// `Content-Length` body, have arrived or the deadline passes.
fn read_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    stream.set_nonblocking(false).ok();
    stream.set_read_timeout(Some(READ_BUDGET)).ok();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let deadline = Instant::now() + READ_BUDGET;
    loop {
        if Instant::now() >= deadline {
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
                if request_complete(&buf) || Instant::now() >= deadline {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    buf
}

/// Write one HTTP/1.1 response and half-close the socket so Windows
/// delivers a FIN instead of an RST.
fn write_http_response(
    stream: &mut std::net::TcpStream,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &str,
) {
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
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

/// Serve one fixed response; returns the base URL (no trailing path).
/// `headers` are extra `Name: value` lines (status line + content-length
/// are automatic).
pub fn serve_once(
    status: u16,
    reason: &'static str,
    headers: &'static [(&'static str, &'static str)],
    body: &'static str,
) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("stub bind");
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _raw = read_http_request(&mut stream);
        write_http_response(&mut stream, status, reason, headers, body);
    });
    (base, handle)
}

/// Serve one success response and keep the raw request, including the body.
pub fn serve_capture() -> (String, Arc<std::sync::Mutex<Vec<u8>>>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("stub bind");
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let slot = Arc::clone(&captured);
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let buf = read_http_request(&mut stream);
        if let Ok(mut guard) = slot.lock() {
            *guard = buf;
        }
        write_http_response(&mut stream, 202, "Accepted", &[], "");
    });
    (base, captured, handle)
}

/// Blocking multi-request loopback stub. The listener stays blocking.
pub struct StubHandle {
    stop: Arc<AtomicBool>,
    addr: std::net::SocketAddr,
    join: Option<JoinHandle<()>>,
}

impl StubHandle {
    /// Stop the accept loop, wake a blocked `accept`, and join the thread.
    pub fn join(mut self) {
        self.wake();
        if let Some(handle) = self.join.take() {
            handle.join().unwrap();
        }
    }

    fn wake(&self) {
        self.stop.store(true, Ordering::Release);
        let _ = std::net::TcpStream::connect(self.addr);
    }
}

impl Drop for StubHandle {
    fn drop(&mut self) {
        self.wake();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

type StubReply = (
    u16,
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
);

/// Bind `127.0.0.1:0` and answer `expected` requests on a blocking listener.
pub fn serve_many(
    expected: usize,
    responder: impl Fn(&str) -> StubReply + Send + 'static,
) -> (String, StubHandle) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("stub bind");
    let addr = listener.local_addr().expect("stub addr");
    let base = format!("http://127.0.0.1:{}", addr.port());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let join = std::thread::spawn(move || {
        for _ in 0..expected {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let raw = read_http_request(&mut stream);
            if raw.is_empty() && stop_thread.load(Ordering::Acquire) {
                break;
            }
            let text = String::from_utf8_lossy(&raw);
            let (status, reason, headers, body) = responder(&text);
            write_http_response(&mut stream, status, reason, headers, body);
        }
    });
    (
        base,
        StubHandle {
            stop,
            addr,
            join: Some(join),
        },
    )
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

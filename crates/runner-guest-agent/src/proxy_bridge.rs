//! In-guest localhost-to-vsock secret proxy forwarder.
//!
//! The guest binds `127.0.0.1:0` and relays each accepted TCP
//! connection to the host proxy listener. Tokens never appear in
//! error strings.

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::net::{Shutdown, TcpListener, TcpStream};
#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::thread;
use std::thread::JoinHandle;
#[cfg(unix)]
use std::time::Duration;

use crate::SecretProxySpec;

#[cfg(unix)]
const MAX_CONNECTIONS: usize = 64;
const PROXY_AUTH_USER: &str = "runner";

static UDS_BASE_PATH: Mutex<Option<String>> = Mutex::new(None);

/// Remember the `--uds` base path so hermetic tests can dial
/// `<base>_<port>` instead of a real vsock device.
pub fn set_uds_base_path(path: Option<String>) {
    if let Ok(mut slot) = UDS_BASE_PATH.lock() {
        *slot = path;
    }
}

#[cfg(unix)]
fn uds_base_path() -> Option<String> {
    UDS_BASE_PATH.lock().ok().and_then(|slot| slot.clone())
}

/// Live localhost forwarder. Drop stops the accept loop and joins workers.
pub struct ProxyBridge {
    local_port: u16,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    #[cfg(unix)]
    lives: Arc<Mutex<Vec<LiveConn>>>,
}

impl ProxyBridge {
    /// Bind loopback and start the bounded accept loop.
    pub fn start(spec: &SecretProxySpec) -> Result<Self, String> {
        spec.validate()?;
        start_bridge(spec.vsock_port)
    }

    /// Local TCP port the child should use.
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Stop accepting, close live sockets, and join relay threads.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        let _ = TcpStream::connect(("127.0.0.1", self.local_port));
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
        #[cfg(unix)]
        if let Ok(lives) = self.lives.lock() {
            for live in lives.iter() {
                live.shutdown();
            }
        }
        if let Ok(mut workers) = self.workers.lock() {
            for worker in workers.drain(..) {
                let _ = worker.join();
            }
        }
        #[cfg(unix)]
        if let Ok(mut lives) = self.lives.lock() {
            lives.clear();
        }
    }
}

impl Drop for ProxyBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Scrub proxy bypass and secret keys, then inject the local proxy URL.
pub fn apply_proxy_env(env: &mut Vec<(String, String)>, spec: &SecretProxySpec, local_port: u16) {
    env.retain(|(key, _)| !scrub_env_key(key, spec));
    let url = proxy_url(spec, local_port);
    const PROXY_KEYS: [&str; 4] = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];
    env.retain(|(existing, _)| {
        !PROXY_KEYS
            .iter()
            .any(|key| existing.eq_ignore_ascii_case(key))
    });
    for key in PROXY_KEYS {
        env.push((key.to_string(), url.clone()));
    }
}

/// Remove inherited bypass and secret keys from a child command.
pub fn scrub_command_env(command: &mut std::process::Command, spec: &SecretProxySpec) {
    command.env_clear();
    for (key, value) in std::env::vars() {
        if !scrub_env_key(&key, spec) {
            command.env(key, value);
        }
    }
}

fn scrub_env_key(key: &str, spec: &SecretProxySpec) -> bool {
    key.eq_ignore_ascii_case("NO_PROXY")
        || key.eq_ignore_ascii_case("HTTP_PROXY")
        || key.eq_ignore_ascii_case("HTTPS_PROXY")
        || spec
            .secret_env_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(key))
}

fn proxy_url(spec: &SecretProxySpec, local_port: u16) -> String {
    format!(
        "http://{PROXY_AUTH_USER}:{}@127.0.0.1:{local_port}",
        spec.proxy_auth_token
    )
}

#[cfg(unix)]
fn start_bridge(vsock_port: u32) -> Result<ProxyBridge, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("secret proxy local bind failed: {e}"))?;
    let local_port = listener
        .local_addr()
        .map_err(|e| format!("secret proxy local addr failed: {e}"))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("secret proxy listener setup failed: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let workers = Arc::new(Mutex::new(Vec::new()));
    let lives = Arc::new(Mutex::new(Vec::new()));
    let live = Arc::new(AtomicUsize::new(0));
    let next_id = Arc::new(AtomicUsize::new(1));
    let accept_stop = Arc::clone(&stop);
    let accept_workers = Arc::clone(&workers);
    let accept_lives = Arc::clone(&lives);
    let accept_live = Arc::clone(&live);
    let accept_ids = Arc::clone(&next_id);
    let accept = thread::spawn(move || {
        accept_loop(
            listener,
            vsock_port,
            accept_stop,
            accept_workers,
            accept_lives,
            accept_live,
            accept_ids,
        );
    });
    Ok(ProxyBridge {
        local_port,
        stop,
        accept: Some(accept),
        workers,
        lives,
    })
}

#[cfg(windows)]
fn start_bridge(_vsock_port: u32) -> Result<ProxyBridge, String> {
    Err("in-guest secret proxy bridge is unsupported on this platform".to_string())
}

#[cfg(unix)]
fn accept_loop(
    listener: TcpListener,
    vsock_port: u32,
    stop: Arc<AtomicBool>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    lives: Arc<Mutex<Vec<LiveConn>>>,
    live: Arc<AtomicUsize>,
    next_id: Arc<AtomicUsize>,
) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((client, _)) => {
                if stop.load(Ordering::SeqCst) {
                    let _ = client.shutdown(Shutdown::Both);
                    break;
                }
                if live.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    let _ = client.shutdown(Shutdown::Both);
                    continue;
                }
                live.fetch_add(1, Ordering::SeqCst);
                let live_worker = Arc::clone(&live);
                let worker_stop = Arc::clone(&stop);
                let worker_lives = Arc::clone(&lives);
                let conn_id = next_id.fetch_add(1, Ordering::SeqCst);
                let worker = thread::spawn(move || {
                    let _ = relay_one(client, vsock_port, conn_id, worker_stop, worker_lives);
                    live_worker.fetch_sub(1, Ordering::SeqCst);
                });
                if let Ok(mut slot) = workers.lock() {
                    let mut still = Vec::with_capacity(slot.len() + 1);
                    for handle in slot.drain(..) {
                        if handle.is_finished() {
                            let _ = handle.join();
                        } else {
                            still.push(handle);
                        }
                    }
                    still.push(worker);
                    *slot = still;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    while let Ok((client, _)) = listener.accept() {
        let _ = client.shutdown(Shutdown::Both);
    }
}

#[cfg(unix)]
struct LiveConn {
    id: usize,
    client: TcpStream,
    upstream: Upstream,
}

#[cfg(unix)]
impl LiveConn {
    fn shutdown(&self) {
        let _ = self.client.shutdown(Shutdown::Both);
        self.upstream.shutdown_both();
    }
}

#[cfg(unix)]
fn relay_one(
    client: TcpStream,
    vsock_port: u32,
    conn_id: usize,
    stop: Arc<AtomicBool>,
    lives: Arc<Mutex<Vec<LiveConn>>>,
) -> std::io::Result<()> {
    let _ = client.set_nonblocking(false);
    if stop.load(Ordering::SeqCst) {
        let _ = client.shutdown(Shutdown::Both);
        return Ok(());
    }
    let upstream = match dial_upstream(vsock_port) {
        Ok(stream) => stream,
        Err(err) => {
            let _ = client.shutdown(Shutdown::Both);
            return Err(err);
        }
    };
    if let (Ok(client_guard), Ok(upstream_guard)) = (client.try_clone(), upstream.try_clone_box()) {
        if let Ok(mut slot) = lives.lock() {
            slot.push(LiveConn {
                id: conn_id,
                client: client_guard,
                upstream: upstream_guard,
            });
        }
    }
    if stop.load(Ordering::SeqCst) {
        let _ = client.shutdown(Shutdown::Both);
        upstream.shutdown_both();
        unregister_live(&lives, conn_id);
        return Ok(());
    }
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone_box()?;
    let to_upstream = thread::spawn(move || {
        let _ = copy_stream(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown_write();
    });
    let mut upstream_read = upstream;
    let mut client_write = client;
    let _ = copy_stream(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let _ = to_upstream.join();
    unregister_live(&lives, conn_id);
    Ok(())
}

#[cfg(unix)]
fn unregister_live(lives: &Mutex<Vec<LiveConn>>, conn_id: usize) {
    if let Ok(mut slot) = lives.lock() {
        slot.retain(|live| live.id != conn_id);
    }
}

#[cfg(unix)]
fn dial_upstream(vsock_port: u32) -> std::io::Result<Upstream> {
    if let Some(base) = uds_base_path() {
        let path = format!("{base}_{vsock_port}");
        let stream = std::os::unix::net::UnixStream::connect(path)?;
        return Ok(Upstream::Uds(stream));
    }
    #[cfg(target_os = "linux")]
    {
        let file = crate::connect_host(crate::HOST_CID, vsock_port)?;
        Ok(Upstream::Vsock(file))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = vsock_port;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "secret proxy vsock dial is unsupported on this platform",
        ))
    }
}

#[cfg(unix)]
enum Upstream {
    Uds(std::os::unix::net::UnixStream),
    #[cfg(target_os = "linux")]
    Vsock(std::fs::File),
}

#[cfg(unix)]
impl Upstream {
    fn try_clone_box(&self) -> std::io::Result<Self> {
        match self {
            Self::Uds(stream) => Ok(Self::Uds(stream.try_clone()?)),
            #[cfg(target_os = "linux")]
            Self::Vsock(file) => Ok(Self::Vsock(file.try_clone()?)),
        }
    }

    fn shutdown_write(&mut self) -> std::io::Result<()> {
        match self {
            Self::Uds(stream) => stream.shutdown(Shutdown::Write),
            #[cfg(target_os = "linux")]
            Self::Vsock(file) => crate::ShutdownWrite::shutdown_write(file),
        }
    }

    fn shutdown_both(&self) {
        match self {
            Self::Uds(stream) => {
                let _ = stream.shutdown(Shutdown::Both);
            }
            #[cfg(target_os = "linux")]
            Self::Vsock(file) => {
                let _ = crate::mux::ShutdownBoth::shutdown_both(file);
            }
        }
    }
}

#[cfg(unix)]
impl Read for Upstream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Uds(stream) => stream.read(buf),
            #[cfg(target_os = "linux")]
            Self::Vsock(file) => file.read(buf),
        }
    }
}

#[cfg(unix)]
impl Write for Upstream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Uds(stream) => stream.write(buf),
            #[cfg(target_os = "linux")]
            Self::Vsock(file) => file.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Uds(stream) => stream.flush(),
            #[cfg(target_os = "linux")]
            Self::Vsock(file) => file.flush(),
        }
    }
}

#[cfg(unix)]
fn copy_stream(reader: &mut impl Read, writer: &mut impl Write) -> std::io::Result<u64> {
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::NotConnected
                ) =>
            {
                break;
            }
            Err(err) => return Err(err),
        };
        if let Err(err) = writer.write_all(&buf[..n]) {
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            ) {
                break;
            }
            return Err(err);
        }
        total = total.saturating_add(n as u64);
    }
    let _ = writer.flush();
    Ok(total)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::SECRET_PROXY_VSOCK_PORT;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use std::time::Instant;

    struct ShortTmpDir {
        path: PathBuf,
    }

    impl ShortTmpDir {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let mix = (std::process::id() as u64)
                ^ COUNTER.fetch_add(1, AtomicOrdering::SeqCst)
                ^ std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64;
            for attempt in 0..32u64 {
                let path = PathBuf::from(format!("/tmp/{:08x}", (mix ^ attempt) as u32));
                match std::fs::create_dir(&path) {
                    Ok(()) => {
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                            .unwrap();
                        return Self { path };
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("short tmp dir: {err}"),
                }
            }
            panic!("short tmp dir retries exhausted");
        }

        fn path(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl Drop for ShortTmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn bridge_relays_bytes_over_uds_and_stops_cleanly() {
        let dir = ShortTmpDir::new();
        let base = dir.path().join("vsock");
        let socket = format!("{}_{}", base.display(), SECRET_PROXY_VSOCK_PORT);
        assert!(
            socket.len() < 40,
            "vsock socket path must stay under 40 bytes: {socket}"
        );
        let listener = UnixListener::bind(&socket).unwrap();
        let echo = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 16];
                if let Ok(n) = stream.read(&mut buf) {
                    let _ = stream.write_all(&buf[..n]);
                }
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        set_uds_base_path(Some(base.display().to_string()));
        let spec = SecretProxySpec {
            vsock_port: SECRET_PROXY_VSOCK_PORT,
            proxy_auth_token: "tok_abc".to_string(),
            secret_env_names: Vec::new(),
        };
        let bridge = ProxyBridge::start(&spec).unwrap();
        let port = bridge.local_port();
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(b"ping").unwrap();
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
        let started = Instant::now();
        drop(bridge);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bridge shutdown hung with an open client"
        );
        // Prove the bridge closed the live relay. Do not reconnect to
        // the freed ephemeral port: a parallel test can reuse it.
        let mut tail = [0u8; 1];
        match client.read(&mut tail) {
            Ok(0) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) => {}
            other => panic!("bridge left the client open after shutdown: {other:?}"),
        }
        drop(client);
        set_uds_base_path(None);
        let _ = echo.join();
        let _ = std::fs::remove_file(&socket);
        drop(dir);
    }
}

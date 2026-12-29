//! AF3 integration: process-tier placeholder injection and fail-closed
//! container/microVM proxy wiring.

use std::time::Duration;

use runner::config::RunnerConfig;
use runner::sandbox::driver::{SandboxDriver, SandboxEngine};
use runner::sandbox::network::NetworkProfile;
use runner::sandbox::secret_proxy::{SecretBindingSpec, SecretProxyConfig};
use runner_cli::agent::resolve_container_network_profile;
use runner_core::auth::SecretString;

fn binding(host: &str, secret: &str) -> SecretBindingSpec {
    SecretBindingSpec {
        env_name: "API_TOKEN".to_string(),
        allowed_host: host.to_string(),
        secret: SecretString::new(secret),
    }
}

#[cfg(unix)]
struct ShortTmpDir {
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl ShortTmpDir {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let mix = (std::process::id() as u64)
            ^ COUNTER.fetch_add(1, Ordering::SeqCst)
            ^ std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64;
        let path = std::path::PathBuf::from(format!("/tmp/{:08x}", mix as u32));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[cfg(unix)]
impl Drop for ShortTmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn from_network_profile_fail_closed_and_populates_allowlists() {
    let err = SecretProxyConfig::from_network_profile(
        Some(&NetworkProfile::Offline),
        vec![binding("api.example.com", "secret")],
    )
    .unwrap_err();
    assert!(err.contains("offline"), "{err}");

    let err = SecretProxyConfig::from_network_profile(
        Some(&NetworkProfile::DomainAllowlist(vec![
            "other.example.com".to_string()
        ])),
        vec![binding("api.example.com", "secret")],
    )
    .unwrap_err();
    assert!(err.contains("allowlist"), "{err}");

    let config = SecretProxyConfig::from_network_profile(
        Some(&NetworkProfile::CidrAllowlist(vec![
            "1.1.1.0/24".to_string()
        ])),
        vec![binding("api.example.com", "secret")],
    )
    .unwrap();
    assert_eq!(config.allowed_cidrs.len(), 1);
}

#[tokio::test]
async fn container_and_microvm_reject_secret_bindings() {
    let bindings = vec![binding("api.example.com", "raw-secret-value")];
    let container =
        SandboxEngine::new(SandboxDriver::Container).with_secret_bindings(bindings.clone());
    let err = container
        .execute(&["true".to_string()], Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(
        err.contains("host-loopback placeholder proxying is not yet supported"),
        "{err}"
    );

    let microvm = SandboxEngine::new(SandboxDriver::MicroVm).with_secret_bindings(bindings);
    let err = microvm
        .execute(&["true".to_string()], Duration::from_secs(5))
        .await
        .unwrap_err();
    if cfg!(windows) {
        assert!(err.contains("unsupported on this platform"), "{err}");
    } else {
        assert!(
            !err.contains("not yet supported in isolated network namespaces"),
            "{err}"
        );
        assert!(
            err.contains("KVM") || err.contains("kernel/rootfs"),
            "{err}"
        );
    }
    assert!(!err.contains("raw-secret-value"), "{err}");
}

#[test]
fn no_network_conflicts_with_egress_allowlists() {
    let mut config = RunnerConfig::default();
    config.security.egress_allow_domains = vec!["api.example.com".to_string()];
    let err = resolve_container_network_profile(&config, true).unwrap_err();
    assert!(err.contains("no_network conflicts"), "{err}");

    config.security.egress_allow_domains.clear();
    config.security.egress_allow_cidrs = vec!["1.1.1.0/24".to_string()];
    let err = resolve_container_network_profile(&config, true).unwrap_err();
    assert!(err.contains("no_network conflicts"), "{err}");
}

#[cfg(unix)]
#[tokio::test]
async fn process_tier_injects_placeholder_and_closes_proxy() {
    let dir = runner::test_support::TempDir::new("af3-proxy").unwrap();
    let engine = SandboxEngine::new(SandboxDriver::Process)
        .with_secret_bindings(vec![binding("api.example.com", "raw-secret-value")]);
    let out = dir.path().join("env.txt");
    let writer = dir.path().join("write-env.sh");
    std::fs::write(
        &writer,
        format!(
            "#!/bin/sh\nprintf 'TOKEN=%s\\nHTTP_PROXY=%s\\nHTTPS_PROXY=%s\\nNO_PROXY=%s\\nno_proxy=%s\\n' \"$API_TOKEN\" \"$HTTP_PROXY\" \"$HTTPS_PROXY\" \"$NO_PROXY\" \"$no_proxy\" > '{}'\n",
            out.display()
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&writer, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let code = engine
        .execute(
            &[writer.to_string_lossy().into_owned()],
            Duration::from_secs(15),
        )
        .await
        .unwrap();
    assert_eq!(code, 0);
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.contains("TOKEN=runner_ph_"), "{text}");
    assert!(!text.contains("raw-secret-value"), "{text}");
    let proxy = text
        .lines()
        .find_map(|line| line.strip_prefix("HTTP_PROXY="))
        .unwrap_or("");
    assert!(proxy.starts_with("http://runner:"), "{text}");
    assert!(
        text.lines()
            .any(|line| line.starts_with("HTTPS_PROXY=http://runner:")),
        "{text}"
    );
    assert!(
        text.contains("NO_PROXY=\n") || text.ends_with("NO_PROXY="),
        "{text}"
    );
    assert!(
        text.contains("no_proxy=\n") || text.ends_with("no_proxy="),
        "{text}"
    );
    let hostport = proxy.rsplit('@').next().unwrap_or("");
    let err = std::net::TcpStream::connect(hostport).unwrap_err();
    assert!(
        err.kind() == std::io::ErrorKind::ConnectionRefused
            || err.kind() == std::io::ErrorKind::TimedOut
            || err.kind() == std::io::ErrorKind::AddrNotAvailable,
        "{err}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_bridge_reaches_vsock_proxy_and_hides_secrets() {
    use runner::guest_agent::proxy_bridge::{apply_proxy_env, set_uds_base_path, ProxyBridge};
    use runner::guest_agent::{SecretProxySpec, SECRET_PROXY_VSOCK_PORT};
    use runner::sandbox::secret_proxy::serve_vsock_proxy;
    use std::io::{Read, Write};

    let dir = ShortTmpDir::new();
    let base = dir.path().join("vsock");
    assert!(
        format!("{}_5001", base.display()).len() < 40,
        "vsock socket path must stay under 40 bytes"
    );
    let handle = serve_vsock_proxy(
        &base,
        SecretProxyConfig {
            bindings: vec![binding("api.example.com", "bridge-secret-value")],
            ..SecretProxyConfig::default()
        },
    )
    .await
    .unwrap();
    set_uds_base_path(Some(base.to_string_lossy().into_owned()));
    let spec = SecretProxySpec {
        vsock_port: SECRET_PROXY_VSOCK_PORT,
        proxy_auth_token: handle.auth_token().to_string(),
        secret_env_names: vec!["API_TOKEN".to_string()],
    };
    let bridge = ProxyBridge::start(&spec).unwrap();
    let mut env = vec![
        ("NO_PROXY".to_string(), "localhost".to_string()),
        ("API_TOKEN".to_string(), "bridge-secret-value".to_string()),
    ];
    apply_proxy_env(&mut env, &spec, bridge.local_port());
    assert!(env.iter().all(|(key, value)| {
        !key.eq_ignore_ascii_case("NO_PROXY")
            && !key.eq_ignore_ascii_case("API_TOKEN")
            && !value.contains("bridge-secret-value")
    }));
    let mut child = std::process::Command::new("env");
    child.env("API_TOKEN", "bridge-secret-value");
    child.env("NO_PROXY", "localhost");
    child.env("No_Proxy", "localhost");
    runner::guest_agent::proxy_bridge::scrub_command_env(&mut child, &spec);
    for (key, value) in &env {
        child.env(key, value);
    }
    let dumped = child.output().unwrap();
    let dumped = String::from_utf8_lossy(&dumped.stdout);
    assert!(!dumped.contains("bridge-secret-value"), "{dumped}");
    assert!(!dumped.lines().any(|line| {
        line.split_once('=')
            .is_some_and(|(key, _)| key.eq_ignore_ascii_case("NO_PROXY"))
    }));
    assert!(
        dumped.contains(&format!(
            "HTTP_PROXY=http://runner:{}@127.0.0.1:{}",
            handle.auth_token(),
            bridge.local_port()
        )),
        "{dumped}"
    );

    let proxy_exchange = |request: String| {
        let port = bridge.local_port();
        tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        })
    };

    let missing = proxy_exchange(
        "GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n".to_string(),
    )
    .await
    .unwrap();
    assert!(missing.contains("407"), "{missing}");
    assert!(!missing.contains("bridge-secret-value"), "{missing}");

    let auth = {
        use base64::Engine;
        let raw = format!("runner:{}", handle.auth_token());
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    };
    let ssrf = proxy_exchange(format!(
        "GET http://169.254.169.254/ HTTP/1.1\r\nHost: 169.254.169.254\r\nProxy-Authorization: {auth}\r\n\r\n"
    ))
    .await
    .unwrap();
    assert!(ssrf.contains("403"), "{ssrf}");
    assert!(!ssrf.contains("bridge-secret-value"), "{ssrf}");

    drop(bridge);
    set_uds_base_path(None);
    handle.shutdown().await;
    let socket = base.with_file_name("vsock_5001");
    assert!(!socket.exists());
}

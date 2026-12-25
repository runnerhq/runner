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
    assert!(
        err.contains("host-loopback placeholder proxying is not yet supported"),
        "{err}"
    );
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
    let script = dir.path().join("show-env.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf 'TOKEN=%s\\nHTTP_PROXY=%s\\nHTTPS_PROXY=%s\\nNO_PROXY=%s\\nno_proxy=%s\\n' \"$API_TOKEN\" \"$HTTP_PROXY\" \"$HTTPS_PROXY\" \"$NO_PROXY\" \"$no_proxy\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let engine = SandboxEngine::new(SandboxDriver::Process)
        .with_secret_bindings(vec![binding("api.example.com", "raw-secret-value")]);
    // Capture by running the script through the engine is stdout-inherit.
    // Use a wrapper that writes env to a file instead.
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

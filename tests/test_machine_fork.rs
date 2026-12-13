//! Machine live-fork tests: full mid-run fork (`Paused` ->
//! `snapshot/create` -> CoW artifact copy -> source `Resumed` ->
//! fork `snapshot/load`) against a mock Firecracker UDS server, plus
//! the snapshot-failure-still-resumes-source path. No KVM required.

#[cfg(unix)]
use runner::sandbox::microvm::FirecrackerClient;
#[cfg(unix)]
use runner_core::fs::machine::{MachineBackend, MachineState, WorkloadProfile};
#[cfg(unix)]
use runner_core::test_support::TempDir;

/// One observed mock request: method, path, raw JSON body.
#[cfg(unix)]
type SeenRequest = (String, String, String);

/// Mock Firecracker API: reads full heads + bodies, records them,
/// materializes the snapshot/mem files named by a `Full` create
/// body, and answers 204 (or 500 for creates when `fail_create`).
#[cfg(unix)]
async fn serve_mock_fc(
    path: std::path::PathBuf,
    seen: std::sync::Arc<tokio::sync::Mutex<Vec<SeenRequest>>>,
    fail_create: bool,
) {
    let _ = std::fs::remove_file(&path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let seen = seen.clone();
        tokio::spawn(async move {
            handle_mock_conn(stream, seen, fail_create).await;
        });
    }
}

#[cfg(unix)]
async fn handle_mock_conn(
    mut stream: tokio::net::UnixStream,
    seen: std::sync::Arc<tokio::sync::Mutex<Vec<SeenRequest>>>,
    fail_create: bool,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|pos| pos + 4)
        {
            break end;
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let content_length: usize = head
        .lines()
        .filter_map(|line| line.strip_prefix("Content-Length:"))
        .filter_map(|value| value.trim().parse().ok())
        .next()
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let request_path = parts.next().unwrap_or("").to_string();
    let body_text = String::from_utf8_lossy(&body).into_owned();
    seen.lock()
        .await
        .push((method, request_path.clone(), body_text.clone()));

    let mut status = "204";
    if request_path == "/snapshot/create" {
        if fail_create {
            status = "500";
        } else if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&body_text) {
            assert_eq!(payload["snapshot_type"], "Full");
            for key in ["snapshot_path", "mem_file_path"] {
                if let Some(path) = payload[key].as_str() {
                    std::fs::write(path, format!("mock-bytes-for-{key}")).unwrap();
                }
            }
        }
    }
    let _ = stream
        .write_all(
            format!(
                "HTTP/1.1 {status} \r\nServer: Firecracker API\r\nConnection: keep-alive\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
    // Keep-alive discipline: hold open like the live server.
    let mut drain = [0u8; 1024];
    loop {
        match stream.read(&mut drain).await {
            Ok(0) | Err(_) => break,
            Ok(_) => continue,
        }
    }
}

#[cfg(unix)]
fn fresh_seen() -> std::sync::Arc<tokio::sync::Mutex<Vec<SeenRequest>>> {
    std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()))
}

/// Wait for the mock to bind: spawned tasks may trail the first
/// client connection, and a missing socket is a hard error.
#[cfg(unix)]
async fn wait_for_socket(sock: &std::path::Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !sock.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "mock never bound {}",
            sock.display()
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn live_fork_sequence_pauses_snapshots_copies_and_resumes() {
    let dir = TempDir::new("fork-seq").unwrap();
    let sock = dir.path().join("fc.sock");
    let seen = fresh_seen();
    tokio::spawn(serve_mock_fc(sock.clone(), seen.clone(), false));
    wait_for_socket(&sock).await;

    let staging = dir.path().join("staging");
    let src_rootfs = dir.path().join("source.ext4");
    std::fs::write(&src_rootfs, "source-rootfs-bytes").unwrap();

    let client = FirecrackerClient::new(sock);
    let artifacts = client
        .live_fork_snapshot(&staging, Some(&src_rootfs))
        .await
        .unwrap();

    // Artifacts landed in staging with the captured bytes.
    assert_eq!(
        std::fs::read_to_string(&artifacts.snapshot_path).unwrap(),
        "mock-bytes-for-snapshot_path"
    );
    assert_eq!(
        std::fs::read_to_string(&artifacts.mem_path).unwrap(),
        "mock-bytes-for-mem_file_path"
    );
    let rootfs = artifacts.rootfs_path.expect("rootfs copy");
    assert_eq!(
        std::fs::read_to_string(&rootfs).unwrap(),
        "source-rootfs-bytes"
    );
    // The capture originals are dropped, not committed.
    assert!(!staging.join("capture").exists());

    // Ordered wire sequence with exact state payloads.
    let seen = seen.lock().await;
    let methods: Vec<(&str, &str)> = seen
        .iter()
        .map(|(method, path, _)| (method.as_str(), path.as_str()))
        .collect();
    assert_eq!(
        methods,
        vec![
            ("PATCH", "/vm"),
            ("PUT", "/snapshot/create"),
            ("PATCH", "/vm"),
        ]
    );
    assert!(seen[0].2.contains("\"Paused\""), "{}", seen[0].2);
    assert!(seen[2].2.contains("\"Resumed\""), "{}", seen[2].2);
}

#[cfg(unix)]
#[tokio::test]
async fn snapshot_failure_still_resumes_source() {
    let dir = TempDir::new("fork-fail").unwrap();
    let sock = dir.path().join("fc.sock");
    let seen = fresh_seen();
    tokio::spawn(serve_mock_fc(sock.clone(), seen.clone(), true));
    wait_for_socket(&sock).await;

    let staging = dir.path().join("staging");
    let client = FirecrackerClient::new(sock);
    let err = client.live_fork_snapshot(&staging, None).await.unwrap_err();
    assert!(err.contains("fork snapshot"), "{err}");
    assert!(err.contains("source resumed"), "{err}");

    let seen = seen.lock().await;
    let methods: Vec<(&str, &str)> = seen
        .iter()
        .map(|(method, path, _)| (method.as_str(), path.as_str()))
        .collect();
    assert_eq!(
        methods,
        vec![
            ("PATCH", "/vm"),
            ("PUT", "/snapshot/create"),
            ("PATCH", "/vm"),
        ]
    );
    assert!(seen[2].2.contains("\"Resumed\""), "{}", seen[2].2);
}

#[cfg(unix)]
#[tokio::test]
async fn fork_load_uses_distinct_vsock_uds_override() {
    let dir = TempDir::new("fork-load").unwrap();
    let sock = dir.path().join("fc.sock");
    let seen = fresh_seen();
    tokio::spawn(serve_mock_fc(sock.clone(), seen.clone(), false));
    wait_for_socket(&sock).await;

    // Each fork boots with its own vsock UDS; the override must flow
    // through to `PUT /snapshot/load` verbatim.
    let fork_a_uds = dir.path().join("fork-a").join("run").join("v.sock");
    let fork_b_uds = dir.path().join("fork-b").join("run").join("v.sock");
    let client = FirecrackerClient::new(sock);
    for uds in [&fork_a_uds, &fork_b_uds] {
        client
            .load_snapshot(
                dir.path().join("snapshot.json").as_path(),
                dir.path().join("vm.mem").as_path(),
                uds,
                true,
            )
            .await
            .unwrap();
    }
    let seen = seen.lock().await;
    assert_eq!(seen.len(), 2);
    for ((_, path, body), uds) in seen.iter().zip([&fork_a_uds, &fork_b_uds]) {
        assert_eq!(path, "/snapshot/load");
        assert!(body.contains(&uds.to_string_lossy().into_owned()), "{body}");
    }
    assert_ne!(fork_a_uds, fork_b_uds);
}

/// A traversal fork_name fails in preflight: zero staging dirs
/// created or deleted anywhere, zero workspace hydration, and zero
/// Firecracker API calls (not even pause).
#[cfg(unix)]
#[tokio::test]
async fn traversal_fork_name_fails_before_any_side_effect() {
    use runner::sandbox::machine_runtime::MachineRuntime;
    use runner_core::config::SandboxMachinesConfig;
    use runner_core::fs::machine::NewMachineSpec;

    let dir = TempDir::new("fork-traversal").unwrap();
    let config = SandboxMachinesConfig {
        dir: Some(dir.path().join("machines")),
        ..SandboxMachinesConfig::default()
    };
    let runtime = MachineRuntime::open(&config).unwrap();

    runtime
        .create_machine(&NewMachineSpec::named(
            "prod",
            MachineBackend::Microvm,
            WorkloadProfile::AgentWorkspace,
        ))
        .unwrap();
    runtime
        .store()
        .update_state("prod", MachineState::Running)
        .unwrap();

    let slot = dir.path().join("machines").join("prod");
    let sock = slot.join("run").join("fc.sock");
    let seen = fresh_seen();
    tokio::spawn(serve_mock_fc(sock.clone(), seen.clone(), false));
    wait_for_socket(&sock).await;

    fn listing(path: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(path)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
    let root_before = listing(dir.path().join("machines").as_path());
    let parent_before = listing(dir.path());

    let err = runtime
        .fork_machine("prod", "x/../../outside")
        .await
        .unwrap_err();
    assert!(err.contains("x/../../outside"), "{err}");

    assert!(seen.lock().await.is_empty(), "VM was touched");
    assert_eq!(listing(dir.path().join("machines").as_path()), root_before);
    assert_eq!(listing(dir.path()), parent_before);
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_forks_running_microvm_end_to_end() {
    use runner::sandbox::machine_runtime::MachineRuntime;
    use runner_core::config::SandboxMachinesConfig;
    use runner_core::fs::machine::NewMachineSpec;

    let dir = TempDir::new("fork-runtime").unwrap();
    let config = SandboxMachinesConfig {
        dir: Some(dir.path().join("machines")),
        ..SandboxMachinesConfig::default()
    };
    let runtime = MachineRuntime::open(&config).unwrap();

    runtime
        .create_machine(&NewMachineSpec::named(
            "prod",
            MachineBackend::Microvm,
            WorkloadProfile::AgentWorkspace,
        ))
        .unwrap();
    runtime
        .store()
        .update_state("prod", MachineState::Running)
        .unwrap();

    // The mock answers on the slot's own API socket path.
    let slot = dir.path().join("machines").join("prod");
    let sock = slot.join("run").join("fc.sock");
    let seen = fresh_seen();
    tokio::spawn(serve_mock_fc(sock.clone(), seen.clone(), false));
    wait_for_socket(&sock).await;
    std::fs::write(slot.join("rootfs.ext4"), "prod-rootfs").unwrap();

    let child = runtime.fork_machine("prod", "prod-fork").await.unwrap();
    assert_eq!(child.parent_machine.as_deref(), Some("prod"));
    assert_eq!(child.fork_generation, 1);
    assert_ne!(
        child.vsock_cid,
        runtime.store().load_machine("prod").unwrap().vsock_cid
    );

    let child_slot = dir.path().join("machines").join("prod-fork");
    assert!(child_slot.join("snapshot.json").is_file());
    assert!(child_slot.join("vm.mem").is_file());
    assert!(!child_slot.join("capture").exists());
    assert_eq!(
        std::fs::read_to_string(child_slot.join("rootfs.ext4")).unwrap(),
        "prod-rootfs"
    );

    let seen = seen.lock().await;
    assert!(seen
        .iter()
        .any(|(_, path, body)| path == "/vm" && body.contains("Resumed")));
}

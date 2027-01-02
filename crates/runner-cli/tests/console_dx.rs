#![cfg(unix)]
use runner_core::test_support::TempDir;
use std::process::Command;

fn isolated(home: &TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_runner"));
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("RUNNER_SOCK", home.path().join("ipc.sock"));
    command
}

fn setup(stun: &str) -> TempDir {
    let home = TempDir::new("dx").unwrap();
    let config = home.path().join(".config/runner");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config.toml"),
        format!("[mesh]\nstun_servers = {stun}\n[cache]\nlisten = \"127.0.0.1:0\"\n"),
    )
    .unwrap();
    home
}

#[test]
fn doctor_summarizes_unusable_stun_endpoints() {
    let home = setup(r#"["[::1]:3478","127.0.0.1:3478"]"#);
    let output = isolated(&home).arg("doctor").output().unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        report
            .lines()
            .any(|l| l.starts_with("[!] nat") && l.contains("STUN")),
        "{report} {stderr}"
    );
    for noise in [
        "STUN server",
        "peer transport send",
        "os error 22",
        "os error 97",
    ] {
        assert!(!stderr.contains(noise), "{stderr}");
    }
}

#[test]
fn background_start_stop_and_immediate_status() {
    let home = setup("[]");
    let run = |cmd| isolated(&home).arg(cmd).output().unwrap();
    let start = run("start");
    assert!(
        start.status.success(),
        "{start:?} {:?}",
        std::fs::read_to_string(home.path().join(".runner/runner.log"))
    );
    let active = run("status");
    let stop = run("stop");
    let stopped = run("status");
    assert!(
        String::from_utf8_lossy(&active.stdout).contains("healthy"),
        "{active:?}"
    );
    assert!(stop.status.success(), "{stop:?}");
    assert!(
        stopped.status.success()
            && String::from_utf8_lossy(&stopped.stdout).contains("runner stopped"),
        "{stopped:?}"
    );
    assert!(!home.path().join("ipc.sock").exists());
    assert!(!home.path().join(".runner/runner.pid").exists());
}

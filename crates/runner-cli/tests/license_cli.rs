//! `runner license` stays offline and never prints the raw token.

use std::process::Command;

fn runner(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runner"));
    cmd.env_remove("RUNNER_LICENSE");
    cmd.env_remove("RUNNER_LICENSE_PUBKEY");
    cmd.env("HOME", home);
    cmd
}

#[test]
fn status_is_community_and_rejects_a_bad_token_without_writing() {
    let home = std::env::temp_dir().join(format!(
        "runner-license-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&home).unwrap();
    let status = runner(&home)
        .args(["license", "status", "--format", "json"])
        .output()
        .expect("spawn");
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let body = String::from_utf8_lossy(&status.stdout);
    assert!(body.contains("\"tier\": \"community\""), "{body}");
    assert!(body.contains("\"source\": \"none\""), "{body}");
    assert!(body.contains("\"verified\": false"), "{body}");
    // Commercial 5-PC cap: 1 coordinator + 4 remote peers.
    assert!(body.contains("\"max_nodes\": 4"), "{body}");
    assert!(!body.contains("eyJ"), "{body}");

    let secret = "not-a-jwt-secret-token";
    let activate = runner(&home)
        .args(["license", "activate", "--key", secret])
        .output()
        .expect("spawn");
    assert!(!activate.status.success());
    let err = String::from_utf8_lossy(&activate.stderr);
    assert!(!err.contains(secret), "{err}");
    assert!(!home.join(".config/runner/license").exists());

    let cleared = runner(&home)
        .args(["license", "clear"])
        .output()
        .expect("spawn");
    assert!(
        cleared.status.success(),
        "{}",
        String::from_utf8_lossy(&cleared.stderr)
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn policy_inspect_fails_closed_on_community_with_upgrade_hint() {
    let home = std::env::temp_dir().join(format!(
        "runner-policy-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&home).unwrap();
    let gated = runner(&home)
        .args(["policy", "inspect"])
        .output()
        .expect("spawn");
    assert!(!gated.status.success());
    let err = String::from_utf8_lossy(&gated.stderr);
    assert!(err.contains("Team license"), "{err}");
    assert!(err.contains("community"), "{err}");
    // Nothing leaks to stdout on the gated path.
    let out = String::from_utf8_lossy(&gated.stdout);
    assert!(out.trim().is_empty(), "{out}");
    let _ = std::fs::remove_dir_all(&home);
}

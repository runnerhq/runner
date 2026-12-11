//! `runner bench` speaks JSON and Markdown on every host.

use std::process::Command;

fn runner() -> Command {
    Command::new(env!("CARGO_BIN_EXE_runner"))
}

#[test]
fn bench_json_and_markdown_for_three_iterations() {
    let json = runner()
        .args([
            "bench",
            "--iterations",
            "3",
            "--warmup",
            "0",
            "--soak-secs",
            "0",
            "--format",
            "json",
            "--suite",
            "cow,flake,ha",
        ])
        .output()
        .expect("spawn runner bench");
    assert!(
        json.status.success(),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    let body = String::from_utf8_lossy(&json.stdout);
    assert!(body.contains("\"name\": \"cow\""), "{body}");
    assert!(body.contains("\"name\": \"flake\""), "{body}");
    assert!(body.contains("\"name\": \"ha\""), "{body}");
    assert!(body.contains("\"iterations\": 3"), "{body}");
    assert!(body.contains("\"p50_us\""), "{body}");
    assert!(body.contains("\"p99_us\""), "{body}");
    assert!(body.contains("\"ops_per_sec\""), "{body}");

    let markdown = runner()
        .args([
            "bench",
            "--iterations",
            "3",
            "--warmup",
            "1",
            "--soak-secs",
            "0",
            "--format",
            "markdown",
            "--suite",
            "flake,cow",
        ])
        .output()
        .expect("spawn runner bench");
    assert!(
        markdown.status.success(),
        "{}",
        String::from_utf8_lossy(&markdown.stderr)
    );
    let body = String::from_utf8_lossy(&markdown.stdout);
    assert!(body.contains("# runner bench"), "{body}");
    assert!(body.contains("p99_us"), "{body}");
    assert!(body.contains("| flake |"), "{body}");
    assert!(body.contains("| 3 |"), "{body}");
}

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

fn bench_args(extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "bench".to_string(),
        "--iterations".to_string(),
        "3".to_string(),
        "--warmup".to_string(),
        "0".to_string(),
        "--soak-secs".to_string(),
        "0".to_string(),
        "--format".to_string(),
        "text".to_string(),
        "--suite".to_string(),
        "flake".to_string(),
    ];
    args.extend(extra.iter().map(|item| item.to_string()));
    args
}

#[test]
fn bench_save_writes_samples_and_compare_reports_mwu() {
    let dir = std::env::temp_dir().join(format!(
        "runner-bench-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let baseline = dir.join("baseline.json");
    let baseline_arg = baseline.to_string_lossy().to_string();

    let saved = runner()
        .args(bench_args(&["--save", &baseline_arg]))
        .output()
        .expect("spawn runner bench --save");
    assert!(
        saved.status.success(),
        "{}",
        String::from_utf8_lossy(&saved.stderr)
    );
    let raw = std::fs::read_to_string(&baseline).expect("baseline file");
    assert!(raw.contains("\"samples_ns\""), "{raw}");
    assert!(raw.contains("\"name\": \"flake\""), "{raw}");

    // A generous threshold keeps the verdict quiet while still
    // exercising the Mann-Whitney U comparison path end to end.
    let quiet = runner()
        .args(bench_args(&[
            "--compare",
            &baseline_arg,
            "--max-regression-pct",
            "1000000",
        ]))
        .output()
        .expect("spawn runner bench --compare");
    assert!(
        quiet.status.success(),
        "{}",
        String::from_utf8_lossy(&quiet.stderr)
    );
    let body = String::from_utf8_lossy(&quiet.stdout);
    assert!(body.contains("comparison vs"), "{body}");
    assert!(body.contains("mwu p="), "{body}");
    assert!(!body.contains("REGRESSED"), "{body}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bench_compare_fails_closed_on_regression() {
    let dir = std::env::temp_dir().join(format!(
        "runner-bench-cli-reg-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // Hand-written 1µs baseline (no stored samples): any real flake
    // run is orders of magnitude slower, so the median gate fires
    // deterministically while MWU honestly reports no evidence.
    let baseline = dir.join("fast.json");
    std::fs::write(
        &baseline,
        r#"{"host":{"os":"test","arch":"test","is_wsl2":false,"logical_cores":1,"build_profile":"debug","bench_fs_kind":"tmpfs","cow_native":false},"results":[{"name":"flake","iterations":3,"min_us":1,"p50_us":1,"p95_us":1,"p99_us":1,"max_us":1,"ops_per_sec":0.0,"mb_per_sec":0.0,"iqr_us":0.0,"mad_us":0.0}]}"#,
    )
    .unwrap();
    let baseline_arg = baseline.to_string_lossy().to_string();

    let regressed = runner()
        .args(bench_args(&["--compare", &baseline_arg]))
        .output()
        .expect("spawn runner bench --compare");
    assert!(!regressed.status.success());
    let body = String::from_utf8_lossy(&regressed.stdout);
    assert!(
        body.contains("mwu p=1.0000 not-significant REGRESSED"),
        "{body}"
    );
    let err = String::from_utf8_lossy(&regressed.stderr);
    assert!(err.contains("1 benchmark regression(s)"), "{err}");

    // Garbage baselines fail closed instead of gating on noise.
    let junk = dir.join("junk.json");
    std::fs::write(&junk, "{oops").unwrap();
    let junk_arg = junk.to_string_lossy().to_string();
    let failed = runner()
        .args(bench_args(&["--compare", &junk_arg]))
        .output()
        .expect("spawn runner bench --compare junk");
    assert!(!failed.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

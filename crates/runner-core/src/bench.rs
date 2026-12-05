//! Cross-platform microbenchmarks for local CI paths.
//!
//! Timings use [`std::time::Instant`]. Rates are zero when a sample
//! set has no elapsed time, so a fast empty loop cannot report
//! infinity. Percentiles are nearest-rank on the sorted samples.

use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cache::store::CacheStore;
use crate::flake::{FlakeInput, FlakeTracker, WorkerOutcomeFields};
use crate::fs::cow::cow_clone_tree;

/// One named measurement.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BenchResult {
    pub name: String,
    pub iterations: u64,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub max_us: u64,
    pub ops_per_sec: f64,
    pub mb_per_sec: f64,
}

/// Host the samples were taken on, plus the suite results.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BenchReport {
    pub host: HostProfile,
    pub results: Vec<BenchResult>,
}

/// Machine identity included with every report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostProfile {
    pub os: String,
    pub arch: String,
    pub is_wsl2: bool,
    pub logical_cores: u32,
}

/// Which self-contained suite to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchSuite {
    Cow,
    Cas,
    Flake,
    Ha,
}

impl BenchSuite {
    pub fn name(self) -> &'static str {
        match self {
            Self::Cow => "cow",
            Self::Cas => "cas",
            Self::Flake => "flake",
            Self::Ha => "ha",
        }
    }
}

impl HostProfile {
    /// Current process host. WSL2 is detected from `/proc/version`.
    pub fn detect() -> Self {
        let logical_cores = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1);
        let logical_cores = u32::try_from(logical_cores).unwrap_or(u32::MAX);
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            is_wsl2: detect_wsl2(),
            logical_cores,
        }
    }
}

fn detect_wsl2() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/version")
            .map(|text| text.to_ascii_lowercase().contains("microsoft"))
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// `all`, or a comma-separated list of `cow`, `cas`, `flake`, `ha`.
pub fn parse_suites(text: &str) -> Result<Vec<BenchSuite>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("suite must be all or a comma-separated list".to_string());
    }
    if text.eq_ignore_ascii_case("all") {
        return Ok(vec![
            BenchSuite::Cow,
            BenchSuite::Cas,
            BenchSuite::Flake,
            BenchSuite::Ha,
        ]);
    }
    let mut suites = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        let suite = match part {
            "cow" => BenchSuite::Cow,
            "cas" => BenchSuite::Cas,
            "flake" => BenchSuite::Flake,
            "ha" => BenchSuite::Ha,
            other => {
                return Err(format!(
                    "unknown suite '{other}' (want all, cow, cas, flake, ha)"
                ))
            }
        };
        if !suites.contains(&suite) {
            suites.push(suite);
        }
    }
    if suites.is_empty() {
        return Err("suite list is empty".to_string());
    }
    Ok(suites)
}

/// Nearest-rank percentile. `pct` is `50.0` or `95.0`. Empty input is 0.
pub fn nearest_rank(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let count = sorted.len() as f64;
    let rank = (pct / 100.0 * count).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[index]
}

/// Summarize durations. `bytes_per_op` is the payload moved each iteration
/// (zero when the suite is not a throughput test).
pub fn summarize(name: &str, samples: &[Duration], bytes_per_op: u64) -> BenchResult {
    let mut micros: Vec<u64> = samples
        .iter()
        .map(|sample| u64::try_from(sample.as_micros()).unwrap_or(u64::MAX))
        .collect();
    micros.sort_unstable();
    let total = samples.iter().copied().sum::<Duration>();
    let seconds = total.as_secs_f64();
    let iterations = samples.len() as u64;
    let (ops_per_sec, mb_per_sec) = if seconds <= 0.0 || iterations == 0 {
        (0.0, 0.0)
    } else {
        let ops = iterations as f64 / seconds;
        let mb = (bytes_per_op as f64) * (iterations as f64) / 1_000_000.0 / seconds;
        (ops, mb)
    };
    BenchResult {
        name: name.to_string(),
        iterations,
        min_us: micros.first().copied().unwrap_or(0),
        p50_us: nearest_rank(&micros, 50.0),
        p95_us: nearest_rank(&micros, 95.0),
        max_us: micros.last().copied().unwrap_or(0),
        ops_per_sec,
        mb_per_sec,
    }
}

pub fn format_json(report: &BenchReport) -> Result<String, String> {
    serde_json::to_string_pretty(report).map_err(|err| format!("bench json: {err}"))
}

pub fn format_markdown(report: &BenchReport) -> String {
    let mut out = String::from("# runner bench\n\n");
    out.push_str(&format!(
        "host: {} {} cores {} wsl2 {}\n\n",
        report.host.os, report.host.arch, report.host.logical_cores, report.host.is_wsl2
    ));
    out.push_str(
        "| suite | iterations | min_us | p50_us | p95_us | max_us | ops_per_sec | mb_per_sec |\n",
    );
    out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for result in &report.results {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
            result.name,
            result.iterations,
            result.min_us,
            result.p50_us,
            result.p95_us,
            result.max_us,
            result.ops_per_sec,
            result.mb_per_sec,
        ));
    }
    out
}

pub fn format_text(report: &BenchReport) -> String {
    let mut out = format!(
        "host {} {} cores {} wsl2 {}\n",
        report.host.os, report.host.arch, report.host.logical_cores, report.host.is_wsl2
    );
    for result in &report.results {
        out.push_str(&format!(
            "{} iterations {} min_us {} p50_us {} p95_us {} max_us {} ops_per_sec {} mb_per_sec {}\n",
            result.name,
            result.iterations,
            result.min_us,
            result.p50_us,
            result.p95_us,
            result.max_us,
            result.ops_per_sec,
            result.mb_per_sec,
        ));
    }
    out
}

pub fn render_report(report: &BenchReport, format: &str) -> Result<String, String> {
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => Ok(format_text(report)),
        "json" => format_json(report),
        "markdown" | "md" => Ok(format_markdown(report)),
        other => Err(format!(
            "bench format '{other}' must be text, json, or markdown"
        )),
    }
}

/// `cow_clone_tree` latency over a fixed four-file tree.
pub fn bench_cow(iterations: u32) -> Result<BenchResult, String> {
    let root = crate::test_support::TempDir::new("bench-cow").map_err(|err| err.to_string())?;
    let src = root.path().join("src");
    for name in ["a.txt", "b.txt", "sub/c.txt", "sub/d.txt"] {
        let path = src.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| format!("bench cow dir: {err}"))?;
        }
        std::fs::write(&path, b"bench-bytes-0123456789")
            .map_err(|err| format!("bench cow file: {err}"))?;
    }
    let mut samples = Vec::with_capacity(iterations as usize);
    for index in 0..iterations {
        let dst = root.path().join(format!("dst-{index}"));
        let started = std::time::Instant::now();
        cow_clone_tree(&src, &dst).map_err(|err| format!("bench cow: {err}"))?;
        samples.push(started.elapsed());
        let _ = std::fs::remove_dir_all(&dst);
    }
    Ok(summarize("cow", &samples, 0))
}

/// `CacheStore` CAS write plus SHA-256 read throughput.
pub fn bench_cas(iterations: u32) -> Result<BenchResult, String> {
    let root = crate::test_support::TempDir::new("bench-cas").map_err(|err| err.to_string())?;
    let store = CacheStore::open(root.path(), 64 * 1024 * 1024)?;
    let payload = vec![0x5au8; 64 * 1024];
    let digest = sha256_hex(&payload);
    let mut samples = Vec::with_capacity(iterations as usize);
    for index in 0..iterations {
        let scope = format!("bench-{index}");
        let started = std::time::Instant::now();
        store
            .put_cas(&scope, &digest, &payload)
            .map_err(|err| format!("bench cas put: {err}"))?;
        let got = store.get_cas(&scope, &digest);
        if got.is_none() {
            return Err("bench cas get missed".to_string());
        }
        samples.push(started.elapsed());
    }
    Ok(summarize("cas", &samples, payload.len() as u64 * 2))
}

/// `FlakeTracker::record` plus `snapshot` latency.
pub fn bench_flake(iterations: u32) -> Result<BenchResult, String> {
    let mut tracker = FlakeTracker::new();
    let mut samples = Vec::with_capacity(iterations as usize);
    for index in 0..iterations {
        let started = std::time::Instant::now();
        tracker.record(FlakeInput::from_worker(
            "bench",
            "acme/app",
            index % 2 == 0,
            WorkerOutcomeFields {
                exit_code: Some(0),
                killed: false,
            },
            Some(format!("rev-{index}")),
            u64::from(index),
        ));
        let _ = tracker.snapshot(Some("bench"), Some("acme/app"));
        samples.push(started.elapsed());
    }
    Ok(summarize("flake", &samples, 0))
}

/// Build a report from already-timed results plus the detected host.
pub fn report_from(results: Vec<BenchResult>) -> BenchReport {
    BenchReport {
        host: HostProfile::detect(),
        results,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_percentiles() {
        let samples = [10u64, 20, 30, 40];
        assert_eq!(nearest_rank(&samples, 50.0), 20);
        assert_eq!(nearest_rank(&samples, 95.0), 40);
        assert_eq!(nearest_rank(&samples, 1.0), 10);
        assert_eq!(nearest_rank(&[], 50.0), 0);
    }

    #[test]
    fn zero_duration_rates_stay_finite() {
        let result = summarize(
            "empty",
            &[Duration::ZERO, Duration::ZERO, Duration::ZERO],
            1_000_000,
        );
        assert_eq!(result.iterations, 3);
        assert_eq!(result.min_us, 0);
        assert_eq!(result.ops_per_sec, 0.0);
        assert_eq!(result.mb_per_sec, 0.0);
        assert!(result.ops_per_sec.is_finite());
        assert!(result.mb_per_sec.is_finite());
    }

    #[test]
    fn json_and_markdown_include_the_suite_fields() {
        let result = summarize(
            "cow",
            &[Duration::from_micros(100), Duration::from_micros(300)],
            0,
        );
        let report = BenchReport {
            host: HostProfile {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
                is_wsl2: false,
                logical_cores: 4,
            },
            results: vec![result],
        };
        let json = format_json(&report).unwrap();
        assert!(json.contains("\"p50_us\""));
        assert!(json.contains("\"ops_per_sec\""));
        assert!(json.contains("\"mb_per_sec\""));
        assert!(json.contains("\"is_wsl2\": false"));
        let markdown = format_markdown(&report);
        assert!(markdown.starts_with("# runner bench"));
        assert!(markdown.contains("| cow |"));
        assert!(markdown.contains("p50_us"));
        let text = format_text(&report);
        assert!(text.contains("cow iterations 2"));
        assert!(parse_suites("all").unwrap().len() == 4);
        assert!(parse_suites("cow, flake").unwrap().len() == 2);
        assert!(parse_suites("nope").is_err());
    }

    #[test]
    fn suites_run_a_few_iterations() {
        let cow = bench_cow(2).unwrap();
        assert_eq!(cow.iterations, 2);
        assert!(cow.ops_per_sec.is_finite());
        let cas = bench_cas(2).unwrap();
        assert_eq!(cas.name, "cas");
        assert!(cas.mb_per_sec.is_finite());
        let flake = bench_flake(2).unwrap();
        assert_eq!(flake.name, "flake");
        assert!(flake.min_us <= flake.max_us);
    }
}

//! Cross-platform microbenchmarks for local CI paths.
//!
//! Timings use [`std::time::Instant`]. Rates are zero when a sample
//! set has no elapsed time, so a fast empty loop cannot report
//! infinity. Percentiles are nearest-rank on the sorted samples.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cache::store::CacheStore;
use crate::flake::{FlakeInput, FlakeTracker, WorkerOutcomeFields};
use crate::fs::cow::{cow_clone_tree, filesystem_type, probe_cow_capability, CowCapability};

/// One named measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchResult {
    pub name: String,
    pub iterations: u64,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub ops_per_sec: f64,
    pub mb_per_sec: f64,
    /// Inter-quartile range in microseconds (dispersion, outlier-proof).
    pub iqr_us: f64,
    /// Median absolute deviation in microseconds (dispersion).
    pub mad_us: f64,
    /// Raw per-iteration samples in nanoseconds, recorded by
    /// [`summarize`] so `--compare` can run a Mann-Whitney U test on
    /// the real distributions instead of comparing bare medians.
    /// Omitted from JSON when `None` (hand-written baselines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samples_ns: Option<Vec<u64>>,
}

/// Host the samples were taken on, plus the suite results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchReport {
    pub host: HostProfile,
    pub results: Vec<BenchResult>,
}

/// Machine identity included with every report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProfile {
    pub os: String,
    pub arch: String,
    pub is_wsl2: bool,
    pub logical_cores: u32,
    /// Cargo build profile (`debug` or `release`).
    pub build_profile: String,
    /// Filesystem kind hosting the bench temp dir (`unknown` when
    /// the probe cannot tell).
    pub bench_fs_kind: String,
    /// Whether the bench temp dir clones natively (measured probe).
    pub cow_native: bool,
}

/// Which self-contained suite to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchSuite {
    Cow,
    Cas,
    Flake,
    Ha,
    Proxy,
}

impl BenchSuite {
    pub fn name(self) -> &'static str {
        match self {
            Self::Cow => "cow",
            Self::Cas => "cas",
            Self::Flake => "flake",
            Self::Ha => "ha",
            Self::Proxy => "proxy",
        }
    }
}

impl HostProfile {
    /// Current process host. WSL2 is detected from `/proc/version`;
    /// the filesystem kind and native-clone support are measured on
    /// the bench temp dir (one 64 KiB probe, cleaned up).
    pub fn detect() -> Self {
        let logical_cores = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1);
        let logical_cores = u32::try_from(logical_cores).unwrap_or(u32::MAX);
        let tmp = std::env::temp_dir();
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            is_wsl2: detect_wsl2(),
            logical_cores,
            build_profile: if cfg!(debug_assertions) {
                "debug".to_string()
            } else {
                "release".to_string()
            },
            bench_fs_kind: filesystem_type(&tmp),
            cow_native: matches!(probe_cow_capability(&tmp), Ok(CowCapability::Native)),
        }
    }
}

/// True inside WSL2 (the distro id differs from the Windows host
/// id, so guests should pass `--attach-host` to share one slot).
pub fn detect_wsl2() -> bool {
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

/// `all`, or a comma-separated list of `cow`, `cas`, `flake`, `ha`, `proxy`.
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
            BenchSuite::Proxy,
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
            "proxy" => BenchSuite::Proxy,
            other => {
                return Err(format!(
                    "unknown suite '{other}' (want all, cow, cas, flake, ha, proxy)"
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

/// Samples to take, plus discarded warmup iterations and an optional soak.
///
/// Field types stay CLI-width (`u32` counts come straight from the
/// frozen `runner bench` flags); every internal counter is `u64` so
/// long soaks cannot overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchOptions {
    pub iterations: u32,
    pub warmup: u32,
    pub soak_secs: u64,
}

/// Hard ceiling on retained samples (memory bound for long soaks).
pub const MAX_SAMPLES: usize = 100_000;
/// Largest accepted bench report file. Reports are kilobytes
/// (even 100k-sample suites stay far below a megabyte); anything
/// bigger is a corrupt or hostile baseline, never a real report.
pub const MAX_BENCH_REPORT_BYTES: usize = 16 * 1024 * 1024;
/// Batch ceiling for adaptive sub-µs batching.
const MAX_BATCH: u64 = 10_000;

impl Default for BenchOptions {
    fn default() -> Self {
        Self {
            iterations: 25,
            warmup: 3,
            soak_secs: 0,
        }
    }
}

/// Run `op` `warmup` times untimed, then collect `iterations` samples.
/// A positive `soak_secs` keeps sampling until that much time has passed.
pub fn collect_samples<F>(options: BenchOptions, mut op: F) -> Result<Vec<Duration>, String>
where
    F: FnMut() -> Result<(), String>,
{
    for _ in 0..u64::from(options.warmup) {
        op()?;
    }
    let mut samples = Vec::new();
    let started = std::time::Instant::now();
    let soak = Duration::from_secs(options.soak_secs);
    loop {
        let enough = samples.len() as u64 >= u64::from(options.iterations.max(1));
        let soaked = options.soak_secs == 0 || started.elapsed() >= soak;
        if enough && soaked {
            break;
        }
        if samples.len() >= MAX_SAMPLES {
            break;
        }
        let tick = std::time::Instant::now();
        op()?;
        samples.push(tick.elapsed());
    }
    Ok(samples)
}

/// Async twin of [`collect_samples`]: same warmup, iteration, soak,
/// and [`MAX_SAMPLES`] ceiling semantics for async suite bodies
/// (the HA hydration suite wires here).
pub async fn collect_samples_async<F, Fut>(
    options: BenchOptions,
    mut op: F,
) -> Result<Vec<Duration>, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    for _ in 0..u64::from(options.warmup) {
        op().await?;
    }
    let mut samples = Vec::new();
    let started = std::time::Instant::now();
    let soak = Duration::from_secs(options.soak_secs);
    loop {
        let enough = samples.len() as u64 >= u64::from(options.iterations.max(1));
        let soaked = options.soak_secs == 0 || started.elapsed() >= soak;
        if enough && soaked {
            break;
        }
        if samples.len() >= MAX_SAMPLES {
            break;
        }
        let tick = std::time::Instant::now();
        op().await?;
        samples.push(tick.elapsed());
    }
    Ok(samples)
}

/// Per-op nanoseconds from one batched measurement. Pure.
pub fn per_op_nanos(elapsed_nanos: u128, batch: u64) -> u64 {
    u64::try_from(elapsed_nanos / u128::from(batch.max(1))).unwrap_or(u64::MAX)
}

/// Next inner batch size: while single-op samples stay sub-µs, grow
/// tenfold (capped) so timing resolution comes from averaging rather
/// than from one noisy tick. Pure.
pub fn adaptive_batch_for(sample_nanos: u64, current: u64) -> u64 {
    let current = current.max(1);
    if sample_nanos < 1_000 {
        current.saturating_mul(10).min(MAX_BATCH)
    } else {
        current
    }
}

/// Batched collection for sub-µs paths: `op` runs `batch` times per
/// sample and the per-op time is averaged, with nanosecond
/// resolution. The first sample sizes the batch (kept as a real
/// sample); collection otherwise matches [`collect_samples`].
pub fn collect_samples_batched<F>(options: BenchOptions, mut op: F) -> Result<Vec<Duration>, String>
where
    F: FnMut() -> Result<(), String>,
{
    for _ in 0..u64::from(options.warmup) {
        op()?;
    }
    let mut samples = Vec::new();
    let started = std::time::Instant::now();
    let soak = Duration::from_secs(options.soak_secs);
    // Probe one sample to size the batch.
    let tick = std::time::Instant::now();
    op()?;
    let probe = tick.elapsed();
    samples.push(probe);
    let batch = adaptive_batch_for(probe_nanos(&probe), 1);
    loop {
        let enough = samples.len() as u64 >= u64::from(options.iterations.max(1));
        let soaked = options.soak_secs == 0 || started.elapsed() >= soak;
        if enough && soaked {
            break;
        }
        if samples.len() >= MAX_SAMPLES {
            break;
        }
        let tick = std::time::Instant::now();
        for _ in 0..batch {
            op()?;
        }
        let per_op = per_op_nanos(tick.elapsed().as_nanos(), batch);
        samples.push(Duration::from_nanos(per_op));
    }
    Ok(samples)
}

fn probe_nanos(sample: &Duration) -> u64 {
    u64::try_from(sample.as_nanos()).unwrap_or(u64::MAX)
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
    let (iqr_us, mad_us) = dispersion_us(samples);
    // Raw samples (nanos, saturating) feed the Mann-Whitney U
    // comparison in `compare_suite_samples`.
    let raw: Vec<u64> = samples
        .iter()
        .map(|sample| u64::try_from(sample.as_nanos()).unwrap_or(u64::MAX))
        .collect();
    BenchResult {
        name: name.to_string(),
        iterations,
        min_us: micros.first().copied().unwrap_or(0),
        p50_us: nearest_rank(&micros, 50.0),
        p95_us: nearest_rank(&micros, 95.0),
        p99_us: nearest_rank(&micros, 99.0),
        max_us: micros.last().copied().unwrap_or(0),
        ops_per_sec: finite_or_zero(ops_per_sec),
        mb_per_sec: finite_or_zero(mb_per_sec),
        iqr_us,
        mad_us,
        samples_ns: Some(raw),
    }
}

/// Non-finite floats become zero so reports stay JSON-clean.
fn finite_or_zero(value: f64) -> f64 {
    if value.is_finite() {
        value
    } else {
        0.0
    }
}

/// `(iqr_us, mad_us)` dispersion from nanosecond-resolution samples
/// (interpolated quartiles plus median absolute deviation). Pure;
/// empty input yields zeros.
fn dispersion_us(samples: &[Duration]) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    let mut nanos: Vec<f64> = samples
        .iter()
        .map(|sample| sample.as_nanos() as f64)
        .collect();
    nanos.sort_by(|a, b| a.total_cmp(b));
    let q1 = quantile(&nanos, 25.0);
    let q3 = quantile(&nanos, 75.0);
    let median = quantile(&nanos, 50.0);
    let mut devs: Vec<f64> = nanos.iter().map(|value| (value - median).abs()).collect();
    devs.sort_by(|a, b| a.total_cmp(b));
    (
        finite_or_zero((q3 - q1) / 1000.0),
        finite_or_zero(quantile(&devs, 50.0) / 1000.0),
    )
}

/// Interpolated percentile over sorted values. Pure.
fn quantile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = pct / 100.0 * (sorted.len() - 1) as f64;
    let low = rank.floor() as usize;
    let high = rank.ceil() as usize;
    let frac = rank - low as f64;
    sorted[low] * (1.0 - frac) + sorted[high] * frac
}

/// Outcome of a Mann–Whitney U comparison over two sample sets.
#[derive(Debug, Clone, PartialEq)]
pub struct MannWhitneyOutcome {
    pub u: f64,
    pub z: f64,
    pub p_two_sided: f64,
    /// True when the shift is significant at α = 0.05.
    pub significant: bool,
}

/// Pure-Rust Mann–Whitney U (two-sided, normal approximation with
/// tie correction and continuity correction). Inputs are per-op
/// nanoseconds; empty input yields a non-significant zero outcome.
pub fn mann_whitney_u(baseline_ns: &[u64], current_ns: &[u64]) -> MannWhitneyOutcome {
    let zero = MannWhitneyOutcome {
        u: 0.0,
        z: 0.0,
        p_two_sided: 1.0,
        significant: false,
    };
    let (n1, n2) = (baseline_ns.len() as f64, current_ns.len() as f64);
    if baseline_ns.is_empty() || current_ns.is_empty() {
        return zero;
    }
    let mut pooled: Vec<(u64, u8)> = Vec::with_capacity(baseline_ns.len() + current_ns.len());
    pooled.extend(baseline_ns.iter().map(|&value| (value, 0)));
    pooled.extend(current_ns.iter().map(|&value| (value, 1)));
    pooled.sort_by_key(|&(value, _)| value);
    // Joint ranks, averaged across ties.
    let mut rank_sum_1 = 0.0;
    let mut ties = 0.0;
    let mut i = 0;
    while i < pooled.len() {
        let mut j = i;
        while j < pooled.len() && pooled[j].0 == pooled[i].0 {
            j += 1;
        }
        let count = (j - i) as f64;
        let avg_rank = (i + 1) as f64 + (count - 1.0) / 2.0;
        for (_, group) in pooled.iter().take(j).skip(i) {
            if *group == 0 {
                rank_sum_1 += avg_rank;
            }
        }
        ties += count.powi(3) - count;
        i = j;
    }
    let u1 = rank_sum_1 - n1 * (n1 + 1.0) / 2.0;
    let u = u1.min(n1 * n2 - u1);
    let mean = n1 * n2 / 2.0;
    let n = n1 + n2;
    let mut variance = n1 * n2 * (n + 1.0) / 12.0;
    if ties > 0.0 && n > 1.0 {
        variance -= n1 * n2 * ties / (12.0 * n * (n - 1.0));
    }
    if variance <= 0.0 || !variance.is_finite() {
        return MannWhitneyOutcome { u, ..zero };
    }
    let signed = u - mean;
    let z = if signed.abs() <= 0.5 {
        0.0
    } else {
        (signed.abs() - 0.5) / variance.sqrt() * signed.signum()
    };
    let p = (2.0 * (1.0 - standard_normal_cdf(z.abs()))).clamp(0.0, 1.0);
    let p = if p.is_finite() { p } else { 1.0 };
    MannWhitneyOutcome {
        u,
        z,
        p_two_sided: p,
        significant: p < 0.05,
    }
}

fn standard_normal_cdf(z: f64) -> f64 {
    0.5 * (1.0 + erf_approx(z / std::f64::consts::SQRT_2))
}

/// Error function, Abramowitz–Stegun 7.1.26 (|ε| ≤ 1.5e-7). Pure.
fn erf_approx(x: f64) -> f64 {
    if x == 0.0 {
        return 0.0;
    }
    let (a1, a2, a3, a4, a5, p) = (
        0.254829592,
        -0.284496736,
        1.421413741,
        -1.453152027,
        1.061405429,
        0.3275911,
    );
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let x = x.abs();
    let t = 1.0 / (1.0 + p * x);
    let poly = ((((a5 * t + a4) * t + a3) * t + a2) * t + a1) * t;
    sign * (1.0 - poly * (-x * x).exp())
}

/// Regression verdict for one suite from raw samples.
#[derive(Debug, Clone, PartialEq)]
pub struct SampleComparison {
    pub name: String,
    pub baseline_p50_us: u64,
    pub current_p50_us: u64,
    /// Median shift in percent (positive means slower).
    pub regression_pct: f64,
    /// True when the median shift exceeds `max_regression_pct`. The
    /// threshold gates; the Mann–Whitney outcome tells whether the
    /// shift is statistically significant or noise.
    pub regressed: bool,
    pub mann_whitney: MannWhitneyOutcome,
}

/// Gate one suite's raw samples on median shift. Pure.
pub fn compare_samples(
    name: &str,
    baseline: &[Duration],
    current: &[Duration],
    max_regression_pct: f64,
) -> SampleComparison {
    let median_of = |samples: &[Duration]| {
        let mut micros: Vec<u64> = samples
            .iter()
            .map(|sample| u64::try_from(sample.as_micros()).unwrap_or(u64::MAX))
            .collect();
        micros.sort_unstable();
        nearest_rank(&micros, 50.0)
    };
    let baseline_p50 = median_of(baseline);
    let current_p50 = median_of(current);
    let regression_pct = regression_pct(baseline_p50, current_p50);
    let baseline_ns: Vec<u64> = baseline
        .iter()
        .map(|sample| u64::try_from(sample.as_nanos()).unwrap_or(u64::MAX))
        .collect();
    let current_ns: Vec<u64> = current
        .iter()
        .map(|sample| u64::try_from(sample.as_nanos()).unwrap_or(u64::MAX))
        .collect();
    SampleComparison {
        name: name.to_string(),
        baseline_p50_us: baseline_p50,
        current_p50_us: current_p50,
        regression_pct,
        regressed: regression_pct > max_regression_pct,
        mann_whitney: mann_whitney_u(&baseline_ns, &current_ns),
    }
}

/// Regression verdict for one suite from report summaries.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SuiteComparison {
    pub name: String,
    pub baseline_p50_us: u64,
    pub current_p50_us: u64,
    pub regression_pct: f64,
    pub regressed: bool,
}

/// Gate whole reports suite-by-suite on p50 medians against
/// `max_regression_pct`. Suites present in only one report are
/// skipped (joined, never gated). Pure.
pub fn compare_reports(
    baseline: &BenchReport,
    current: &BenchReport,
    max_regression_pct: f64,
) -> Vec<SuiteComparison> {
    let mut out = Vec::new();
    for base in &baseline.results {
        if let Some(now) = current
            .results
            .iter()
            .find(|result| result.name == base.name)
        {
            let regression_pct = regression_pct(base.p50_us, now.p50_us);
            out.push(SuiteComparison {
                name: base.name.clone(),
                baseline_p50_us: base.p50_us,
                current_p50_us: now.p50_us,
                regression_pct,
                regressed: regression_pct > max_regression_pct,
            });
        }
    }
    out
}

/// Compare whole reports suite-by-suite: when both sides carry
/// stored raw samples the verdict runs the Mann–Whitney U test on
/// the real distributions; suites without stored samples (hand-
/// written baselines) still gate on median shift but report a
/// non-significant MWU placeholder. Suites present in only one
/// report are skipped (joined, never gated). Pure.
pub fn compare_report_samples(
    baseline: &BenchReport,
    current: &BenchReport,
    max_regression_pct: f64,
) -> Vec<SampleComparison> {
    let to_durations = |ns: &[u64]| {
        ns.iter()
            .map(|&value| Duration::from_nanos(value))
            .collect::<Vec<_>>()
    };
    let mut out = Vec::new();
    for base in &baseline.results {
        let Some(now) = current
            .results
            .iter()
            .find(|result| result.name == base.name)
        else {
            continue;
        };
        match (base.samples_ns.as_deref(), now.samples_ns.as_deref()) {
            (Some(base_ns), Some(now_ns)) => out.push(compare_samples(
                &base.name,
                &to_durations(base_ns),
                &to_durations(now_ns),
                max_regression_pct,
            )),
            _ => {
                let regression_pct = regression_pct(base.p50_us, now.p50_us);
                out.push(SampleComparison {
                    name: base.name.clone(),
                    baseline_p50_us: base.p50_us,
                    current_p50_us: now.p50_us,
                    regression_pct,
                    regressed: regression_pct > max_regression_pct,
                    mann_whitney: mann_whitney_u(&[], &[]),
                });
            }
        }
    }
    out
}

/// One human line per sample comparison, e.g.
/// `cow: 100us -> 140us (+40.0%) mwu p=0.0041 significant REGRESSED`.
/// The trailing `REGRESSED` marker appears only on gated suites. Pure.
pub fn format_sample_comparison(cmp: &SampleComparison) -> String {
    let significance = if cmp.mann_whitney.significant {
        "significant"
    } else {
        "not-significant"
    };
    let verdict = if cmp.regressed { " REGRESSED" } else { "" };
    format!(
        "{}: {}us -> {}us ({:+.1}%) mwu p={:.4} {}{}",
        cmp.name,
        cmp.baseline_p50_us,
        cmp.current_p50_us,
        cmp.regression_pct,
        cmp.mann_whitney.p_two_sided,
        significance,
        verdict
    )
}

/// Persist a report (including raw samples) as pretty JSON.
/// Pure serialization, then one atomic symlink-safe write: a
/// symlinked or non-regular target fails closed instead of
/// following the link.
pub fn save_report(report: &BenchReport, path: &std::path::Path) -> Result<(), String> {
    let text = serde_json::to_string_pretty(report)
        .map_err(|err| format!("bench save {}: {err}", path.display()))?;
    crate::fs::machine::atomic_write_regular_bytes(path, text.as_bytes(), "bench report")
        .map_err(|err| format!("bench save {}: {err}", path.display()))
}

/// Load a report previously written by [`save_report`]. Reads are
/// symlink-safe and capped at [`MAX_BENCH_REPORT_BYTES`].
pub fn load_report(path: &std::path::Path) -> Result<BenchReport, String> {
    let bytes = crate::fs::machine::read_bounded_regular_bytes(
        path,
        MAX_BENCH_REPORT_BYTES,
        "bench report",
    )
    .map_err(|err| format!("bench load {}: {err}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|err| format!("bench load {}: {err}", path.display()))?;
    serde_json::from_str(text).map_err(|err| format!("bench load {}: {err}", path.display()))
}

/// Median shift in percent. A zero baseline counts as 1 µs so a
/// sub-µs suite that slows to something measurable reports a finite
/// (large) shift instead of infinity or NaN.
fn regression_pct(baseline_p50_us: u64, current_p50_us: u64) -> f64 {
    let base = baseline_p50_us.max(1) as f64;
    let pct = (current_p50_us as f64 - baseline_p50_us as f64) / base * 100.0;
    finite_or_zero(pct)
}

pub fn format_json(report: &BenchReport) -> Result<String, String> {
    serde_json::to_string_pretty(report).map_err(|err| format!("bench json: {err}"))
}

/// Escape a Markdown table cell so suite names cannot break the
/// table layout.
fn escape_md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\n', '\r'], " ")
}

pub fn format_markdown(report: &BenchReport) -> String {
    let mut out = String::from("# runner bench\n\n");
    out.push_str(&format!(
        "host: {} {} cores {} wsl2 {} profile {} fs {} cow_native {}\n\n",
        report.host.os,
        report.host.arch,
        report.host.logical_cores,
        report.host.is_wsl2,
        report.host.build_profile,
        report.host.bench_fs_kind,
        report.host.cow_native
    ));
    out.push_str(
        "| suite | iterations | min_us | p50_us | p95_us | p99_us | max_us | ops_per_sec | mb_per_sec | iqr_us | mad_us |\n",
    );
    out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for result in &report.results {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            escape_md_cell(&result.name),
            result.iterations,
            result.min_us,
            result.p50_us,
            result.p95_us,
            result.p99_us,
            result.max_us,
            result.ops_per_sec,
            result.mb_per_sec,
            result.iqr_us,
            result.mad_us,
        ));
    }
    out
}

pub fn format_text(report: &BenchReport) -> String {
    let mut out = format!(
        "host {} {} cores {} wsl2 {} profile {} fs {} cow_native {}\n",
        report.host.os,
        report.host.arch,
        report.host.logical_cores,
        report.host.is_wsl2,
        report.host.build_profile,
        report.host.bench_fs_kind,
        report.host.cow_native
    );
    for result in &report.results {
        out.push_str(&format!(
            "{} iterations {} min_us {} p50_us {} p95_us {} p99_us {} max_us {} ops_per_sec {} mb_per_sec {} iqr_us {} mad_us {}\n",
            result.name,
            result.iterations,
            result.min_us,
            result.p50_us,
            result.p95_us,
            result.p99_us,
            result.max_us,
            result.ops_per_sec,
            result.mb_per_sec,
            result.iqr_us,
            result.mad_us,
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

/// `cow_clone_tree` latency over a fixed four-file tree. Teardown
/// (`remove_dir_all`) runs after timing so clones alone are measured;
/// throughput uses the measured cloned byte count.
pub fn bench_cow(options: BenchOptions) -> Result<BenchResult, String> {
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
    let index = std::cell::Cell::new(0u64);
    let mut cloned_bytes = 0u64;
    let mut dsts = Vec::new();
    let samples = collect_samples(options, || {
        let next = index.get();
        index.set(next.saturating_add(1));
        let dst = root.path().join(format!("dst-{next}"));
        let stats = cow_clone_tree(&src, &dst).map_err(|err| format!("bench cow: {err}"))?;
        cloned_bytes = stats.bytes;
        dsts.push(dst);
        Ok(())
    })?;
    for dst in dsts {
        let _ = std::fs::remove_dir_all(&dst);
    }
    Ok(summarize("cow", &samples, cloned_bytes))
}

/// `CacheStore` CAS write plus SHA-256 read throughput.
pub fn bench_cas(options: BenchOptions) -> Result<BenchResult, String> {
    let root = crate::test_support::TempDir::new("bench-cas").map_err(|err| err.to_string())?;
    let store = CacheStore::open(root.path(), 64 * 1024 * 1024)?;
    let payload = vec![0x5au8; 64 * 1024];
    let digest = sha256_hex(&payload);
    let index = std::cell::Cell::new(0u64);
    let samples = collect_samples(options, || {
        let next = index.get();
        index.set(next.saturating_add(1));
        let scope = format!("bench-{next}");
        store
            .put_cas(&scope, &digest, &payload)
            .map_err(|err| format!("bench cas put: {err}"))?;
        let found = store.get_cas(&scope, &digest);
        std::hint::black_box(&found);
        if found.is_none() {
            return Err("bench cas get missed".to_string());
        }
        Ok(())
    })?;
    Ok(summarize("cas", &samples, payload.len() as u64 * 2))
}

/// `FlakeTracker::record` plus `snapshot` latency (sub-µs path:
/// adaptive inner batching keeps resolution by averaging).
pub fn bench_flake(options: BenchOptions) -> Result<BenchResult, String> {
    let mut tracker = FlakeTracker::new();
    let index = std::cell::Cell::new(0u64);
    let samples = collect_samples_batched(options, || {
        let next = index.get();
        index.set(next.saturating_add(1));
        tracker.record(FlakeInput::from_worker(
            "bench",
            "acme/app",
            next.is_multiple_of(2),
            WorkerOutcomeFields {
                exit_code: Some(0),
                killed: false,
            },
            Some(format!("rev-{next}")),
            next,
        ));
        std::hint::black_box(tracker.snapshot(Some("bench"), Some("acme/app")));
        Ok(())
    })?;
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
        assert_eq!(result.iqr_us, 0.0);
        assert_eq!(result.mad_us, 0.0);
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
                build_profile: "debug".to_string(),
                bench_fs_kind: "tmpfs".to_string(),
                cow_native: false,
            },
            results: vec![result],
        };
        let json = format_json(&report).unwrap();
        assert!(json.contains("\"p50_us\""));
        assert!(json.contains("\"p99_us\""));
        assert!(json.contains("\"ops_per_sec\""));
        assert!(json.contains("\"mb_per_sec\""));
        assert!(json.contains("\"iqr_us\""));
        assert!(json.contains("\"mad_us\""));
        assert!(json.contains("\"is_wsl2\": false"));
        assert!(json.contains("\"build_profile\": \"debug\""));
        assert!(json.contains("\"bench_fs_kind\": \"tmpfs\""));
        assert!(json.contains("\"cow_native\": false"));
        let markdown = format_markdown(&report);
        assert!(markdown.starts_with("# runner bench"));
        assert!(markdown.contains("| cow |"));
        assert!(markdown.contains("p50_us"));
        assert!(markdown.contains("p99_us"));
        assert!(markdown.contains("iqr_us"));
        assert!(markdown.contains("mad_us"));
        assert!(markdown.contains("profile debug"));
        let text = format_text(&report);
        assert!(text.contains("p99_us"));
        assert!(text.contains("cow iterations 2"));
        assert!(parse_suites("all").unwrap().len() == 5);
        assert_eq!(parse_suites("proxy").unwrap(), vec![BenchSuite::Proxy]);
        assert!(parse_suites("cow, flake").unwrap().len() == 2);
        assert!(parse_suites("nope").is_err());
    }

    fn few() -> BenchOptions {
        BenchOptions {
            iterations: 2,
            warmup: 0,
            soak_secs: 0,
        }
    }

    #[test]
    fn suites_run_a_few_iterations() {
        let cow = bench_cow(few()).unwrap();
        assert_eq!(cow.iterations, 2);
        assert!(cow.p99_us >= cow.p50_us);
        assert!(cow.ops_per_sec.is_finite());
        // Measured clone bytes make throughput real (4 files × 22 B).
        assert!(cow.mb_per_sec > 0.0, "{}", cow.mb_per_sec);
        let cas = bench_cas(few()).unwrap();
        assert_eq!(cas.name, "cas");
        assert!(cas.mb_per_sec.is_finite());
        let flake = bench_flake(few()).unwrap();
        assert_eq!(flake.name, "flake");
        assert!(flake.min_us <= flake.max_us);
    }

    #[test]
    fn dispersion_matches_hand_computed_quartiles() {
        let samples = [
            Duration::from_micros(10),
            Duration::from_micros(20),
            Duration::from_micros(30),
            Duration::from_micros(40),
        ];
        let result = summarize("q", &samples, 0);
        // q1 = 17.5, q3 = 32.5 → iqr 15; deviations [15, 5, 5, 15]
        // → mad 10.
        assert!((result.iqr_us - 15.0).abs() < 1e-9, "{}", result.iqr_us);
        assert!((result.mad_us - 10.0).abs() < 1e-9, "{}", result.mad_us);
        assert!(result.iqr_us.is_finite());
        assert!(result.mad_us.is_finite());
        // Constant samples have zero spread.
        let flat = summarize("flat", &[Duration::from_micros(7); 4], 0);
        assert_eq!(flat.iqr_us, 0.0);
        assert_eq!(flat.mad_us, 0.0);
    }

    #[test]
    fn batch_helpers_scale_and_saturate() {
        assert_eq!(per_op_nanos(1000, 4), 250);
        assert_eq!(per_op_nanos(999, 0), 999);
        assert_eq!(per_op_nanos(u128::MAX, 1), u64::MAX);
        assert_eq!(adaptive_batch_for(500, 1), 10);
        assert_eq!(adaptive_batch_for(500, 10), 100);
        assert_eq!(adaptive_batch_for(500, 10_000), 10_000);
        assert_eq!(adaptive_batch_for(999, 0), 10);
        assert_eq!(adaptive_batch_for(1_000, 5), 5);
        assert_eq!(adaptive_batch_for(1_500_000, 1), 1);
        // Batched collection honors iteration counts.
        let calls = std::cell::Cell::new(0u64);
        let samples = collect_samples_batched(few(), || {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(samples.len(), 2);
        assert!(calls.get() >= 2);
    }

    #[test]
    fn mann_whitney_matches_textbook_values() {
        // Disjoint arms: U = 0, significant.
        let outcome = mann_whitney_u(&[1, 2, 3, 4, 5], &[6, 7, 8, 9, 10]);
        assert_eq!(outcome.u, 0.0);
        assert!(outcome.significant);
        assert!(
            (0.005..0.02).contains(&outcome.p_two_sided),
            "{}",
            outcome.p_two_sided
        );
        // Identical arms: U = mean, p = 1, not significant.
        let outcome = mann_whitney_u(&[1, 2, 3], &[1, 2, 3]);
        assert_eq!(outcome.u, 4.5);
        assert_eq!(outcome.p_two_sided, 1.0);
        assert!(!outcome.significant);
        // Empty arms never claim significance.
        let outcome = mann_whitney_u(&[], &[1]);
        assert_eq!(outcome.p_two_sided, 1.0);
        assert!(!outcome.significant);
    }

    #[test]
    fn comparisons_gate_on_median_shift() {
        let base = [Duration::from_micros(100); 5];
        let slow = [Duration::from_micros(150); 5];
        let fast = [Duration::from_micros(90); 5];
        let verdict = compare_samples("s", &base, &slow, 10.0);
        assert_eq!(verdict.baseline_p50_us, 100);
        assert_eq!(verdict.current_p50_us, 150);
        assert!((verdict.regression_pct - 50.0).abs() < 1e-9);
        assert!(verdict.regressed);
        assert!(verdict.mann_whitney.significant);
        let verdict = compare_samples("s", &base, &fast, 10.0);
        assert!(!verdict.regressed);
        let verdict = compare_samples("s", &base, &[Duration::from_micros(105); 5], 10.0);
        assert!(!verdict.regressed);
        // Zero baselines stay finite instead of NaN.
        let verdict = compare_samples("s", &[Duration::ZERO; 3], &[Duration::ZERO; 3], 5.0);
        assert!(!verdict.regressed);
        assert_eq!(verdict.regression_pct, 0.0);
    }

    #[test]
    fn report_comparison_joins_shared_suites_only() {
        let host = || HostProfile {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            is_wsl2: false,
            logical_cores: 4,
            build_profile: "debug".to_string(),
            bench_fs_kind: "ext4".to_string(),
            cow_native: false,
        };
        let result = |name: &str, p50: u64| BenchResult {
            name: name.to_string(),
            iterations: 5,
            min_us: p50,
            p50_us: p50,
            p95_us: p50,
            p99_us: p50,
            max_us: p50,
            ops_per_sec: 0.0,
            mb_per_sec: 0.0,
            iqr_us: 0.0,
            mad_us: 0.0,
            samples_ns: None,
        };
        let baseline = BenchReport {
            host: host(),
            results: vec![result("cow", 100), result("gone", 50)],
        };
        let current = BenchReport {
            host: host(),
            results: vec![result("cow", 130), result("new", 10)],
        };
        let verdicts = compare_reports(&baseline, &current, 10.0);
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].name, "cow");
        assert!(verdicts[0].regressed);
        assert!((verdicts[0].regression_pct - 30.0).abs() < 1e-9);
    }

    #[test]
    fn sample_compare_uses_stored_samples_for_significance() {
        let base: Vec<Duration> = (0..20).map(|_| Duration::from_micros(100)).collect();
        let slow: Vec<Duration> = (0..20).map(|_| Duration::from_micros(140)).collect();
        let host = || HostProfile {
            os: "test".to_string(),
            arch: "test".to_string(),
            is_wsl2: false,
            logical_cores: 1,
            build_profile: "debug".to_string(),
            bench_fs_kind: "tmpfs".to_string(),
            cow_native: false,
        };
        let baseline = BenchReport {
            host: host(),
            results: vec![summarize("cow", &base, 0)],
        };
        let current = BenchReport {
            host: host(),
            results: vec![summarize("cow", &slow, 0)],
        };
        let verdicts = compare_report_samples(&baseline, &current, 10.0);
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].name, "cow");
        assert!(verdicts[0].regressed);
        // Identical-shape shift on stored samples is significant.
        assert!(verdicts[0].mann_whitney.significant);
        let line = format_sample_comparison(&verdicts[0]);
        assert!(line.contains("cow: 100us -> 140us"));
        assert!(line.contains("significant REGRESSED"));
        // Same-distribution reruns stay quiet.
        let quiet = compare_report_samples(&baseline, &baseline, 10.0);
        assert_eq!(quiet.len(), 1);
        assert!(!quiet[0].regressed);
        assert!(!quiet[0].mann_whitney.significant);
        assert!(!format_sample_comparison(&quiet[0]).contains("REGRESSED"));
    }

    #[test]
    fn sample_compare_falls_back_to_medians_without_samples() {
        let plain = |name: &str, p50: u64| BenchResult {
            name: name.to_string(),
            iterations: 5,
            min_us: p50,
            p50_us: p50,
            p95_us: p50,
            p99_us: p50,
            max_us: p50,
            ops_per_sec: 0.0,
            mb_per_sec: 0.0,
            iqr_us: 0.0,
            mad_us: 0.0,
            samples_ns: None,
        };
        let host = || HostProfile {
            os: "test".to_string(),
            arch: "test".to_string(),
            is_wsl2: false,
            logical_cores: 1,
            build_profile: "debug".to_string(),
            bench_fs_kind: "tmpfs".to_string(),
            cow_native: false,
        };
        let baseline = BenchReport {
            host: host(),
            results: vec![plain("cow", 100)],
        };
        let current = BenchReport {
            host: host(),
            results: vec![plain("cow", 130)],
        };
        let verdicts = compare_report_samples(&baseline, &current, 10.0);
        assert_eq!(verdicts.len(), 1);
        // Median gate still fires; MWU honestly reports no evidence.
        assert!(verdicts[0].regressed);
        assert!(!verdicts[0].mann_whitney.significant);
        assert_eq!(verdicts[0].mann_whitney.p_two_sided, 1.0);
    }

    #[test]
    fn save_load_roundtrips_samples() {
        let samples: Vec<Duration> = (0..8).map(|_| Duration::from_micros(42)).collect();
        let report = BenchReport {
            host: HostProfile {
                os: "test".to_string(),
                arch: "test".to_string(),
                is_wsl2: false,
                logical_cores: 1,
                build_profile: "debug".to_string(),
                bench_fs_kind: "tmpfs".to_string(),
                cow_native: false,
            },
            results: vec![summarize("cow", &samples, 0)],
        };
        let dir = std::env::temp_dir().join(format!("runner-bench-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("baseline.json");
        save_report(&report, &path).unwrap();
        let loaded = load_report(&path).unwrap();
        assert_eq!(loaded, report);
        assert_eq!(loaded.results[0].samples_ns.as_ref().unwrap().len(), 8);
        // Missing files and garbage fail closed with context.
        assert!(load_report(&dir.join("absent.json"))
            .unwrap_err()
            .contains("bench load"));
        std::fs::write(dir.join("junk.json"), "{oops").unwrap();
        assert!(load_report(&dir.join("junk.json"))
            .unwrap_err()
            .contains("bench load"));
        std::fs::remove_dir_all(&dir).ok();
    }

    fn sample_report() -> BenchReport {
        BenchReport {
            host: HostProfile {
                os: "test".to_string(),
                arch: "test".to_string(),
                is_wsl2: false,
                logical_cores: 1,
                build_profile: "debug".to_string(),
                bench_fs_kind: "tmpfs".to_string(),
                cow_native: false,
            },
            results: vec![summarize("cow", &[Duration::from_micros(42)], 0)],
        }
    }

    /// No atomic-write temp (`.tmp.<pid>-…`) may survive in `dir`.
    fn assert_no_staging_temps(dir: &std::path::Path) {
        let leftovers: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name())
            .filter(|name| name.to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn save_and_load_refuse_non_regular_targets() {
        let dir = crate::test_support::TempDir::new("bench-nonregular").unwrap();
        let report = sample_report();
        // A directory is neither a save nor a load target.
        let err = save_report(&report, dir.path()).unwrap_err();
        assert!(err.contains("bench save"), "{err}");
        let err = load_report(dir.path()).unwrap_err();
        assert!(err.contains("bench load"), "{err}");
        assert_no_staging_temps(dir.path());
    }

    #[test]
    fn oversize_baseline_fails_closed() {
        let dir = crate::test_support::TempDir::new("bench-oversize").unwrap();
        let path = dir.path().join("baseline.json");
        std::fs::write(&path, vec![b'{'; MAX_BENCH_REPORT_BYTES + 1]).unwrap();
        let err = load_report(&path).unwrap_err();
        assert!(err.contains("bench load"), "{err}");
        assert!(err.contains("exceeds"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_report_fails_closed_without_touching_target() {
        let dir = crate::test_support::TempDir::new("bench-symlink").unwrap();
        let report = sample_report();
        let target = dir.path().join("real.json");
        save_report(&report, &target).unwrap();
        // Symlinked save target: refused before anything is written.
        let save_link = dir.path().join("save-link.json");
        std::os::unix::fs::symlink(&target, &save_link).unwrap();
        let before = std::fs::read(&target).unwrap();
        let err = save_report(&report, &save_link).unwrap_err();
        assert!(err.contains("bench save"), "{err}");
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), before);
        // Symlinked load target: refused before anything is read.
        let load_link = dir.path().join("load-link.json");
        std::os::unix::fs::symlink(&target, &load_link).unwrap();
        let err = load_report(&load_link).unwrap_err();
        assert!(err.contains("bench load"), "{err}");
        assert!(err.contains("symlink"), "{err}");
        assert_no_staging_temps(dir.path());
    }

    #[test]
    fn markdown_cells_cannot_break_the_table() {
        let result = summarize("a|b\nc", &[Duration::from_micros(10)], 0);
        let report = BenchReport {
            host: HostProfile::detect(),
            results: vec![result],
        };
        let markdown = format_markdown(&report);
        assert!(markdown.contains("a\\|b c"), "{markdown}");
        for line in markdown.lines().filter(|line| line.starts_with("| a")) {
            // 12 structural pipes plus the 1 escaped pipe in the cell.
            assert_eq!(line.matches('|').count(), 13, "{line:?}");
        }
        let detected = HostProfile::detect();
        assert!(["debug", "release"].contains(&detected.build_profile.as_str()));
        assert!(!detected.bench_fs_kind.is_empty());
    }

    #[tokio::test]
    async fn async_collection_mirrors_sync_semantics() {
        let calls = std::cell::Cell::new(0u32);
        let samples = collect_samples_async(
            BenchOptions {
                iterations: 2,
                warmup: 3,
                soak_secs: 0,
            },
            || {
                calls.set(calls.get() + 1);
                async { Ok(()) }
            },
        )
        .await
        .unwrap();
        assert_eq!(samples.len(), 2);
        assert_eq!(calls.get(), 5);
    }

    #[test]
    fn collect_samples_discards_warmup_and_soaks() {
        let calls = std::cell::Cell::new(0u32);
        let samples = collect_samples(
            BenchOptions {
                iterations: 2,
                warmup: 3,
                soak_secs: 0,
            },
            || {
                calls.set(calls.get() + 1);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(samples.len(), 2);
        assert_eq!(calls.get(), 5);
        let calls = std::cell::Cell::new(0u32);
        let soaked = collect_samples(
            BenchOptions {
                iterations: 1,
                warmup: 0,
                soak_secs: 1,
            },
            || {
                calls.set(calls.get() + 1);
                std::thread::sleep(Duration::from_millis(200));
                Ok(())
            },
        )
        .unwrap();
        assert!(soaked.len() >= 2, "{}", soaked.len());
        assert!(soaked.len() < 20, "{}", soaked.len());
        assert_eq!(calls.get() as usize, soaked.len());
    }
}

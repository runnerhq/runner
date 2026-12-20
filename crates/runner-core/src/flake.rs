//! Bounded per-job flake tracker.
//!
//! Callers copy a finished worker outcome (`exit_code`, `killed` — the
//! `runner_sandbox` `WorkerOutcome` pair) and any telemetry `LogEvent`
//! text *before* taking the supervisor lock. [`FlakeTracker::record`]
//! and [`FlakeTracker::snapshot`] only touch this table. They do no
//! I/O, so the async lock is never held across a read of the worker,
//! the log ring, or `/proc/pressure`.
//!
//! Oldest jobs and oldest samples drop first, matching
//! [`crate::governor::supervisor::MAX_TRACKED_JOBS`] and the telemetry
//! `RingBuffer`: a re-recorded job moves to the back of the job FIFO,
//! and each job keeps at most [`MAX_SAMPLES_PER_JOB`] samples.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Cap on distinct `(repo_slug, job_name)` series. Oldest drop first.
pub const MAX_FLAKE_JOBS: usize = 128;
/// Cap on outcome samples retained for one job. Oldest drop first.
pub const MAX_SAMPLES_PER_JOB: usize = 32;
/// Cap on redacted log lines stored on one sample. Newest lines win.
pub const MAX_LOG_EXCERPTS: usize = 8;
/// Cap on one stored log line, in Unicode scalars, after redaction.
const MAX_LOG_LINE_CHARS: usize = 512;
/// Cap on a stored label (job, repo, revision, tier, egress).
const MAX_LABEL_CHARS: usize = 256;
/// On-disk flake store schema version.
const FLAKE_STORE_VERSION: u32 = 1;
/// Wilson 95% z-score.
const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// SPRT healthy fail-rate hypothesis.
const SPRT_P0: f64 = 0.05;
/// SPRT unhealthy fail-rate hypothesis.
const SPRT_P1: f64 = 0.25;
/// SPRT type-I error.
const SPRT_ALPHA: f64 = 0.05;
/// SPRT type-II error.
const SPRT_BETA: f64 = 0.10;

/// Failure-time infrastructure context copied before the supervisor lock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlakeInfraContext {
    pub psi_cpu_some_pct_x100: Option<u32>,
    pub psi_mem_some_pct_x100: Option<u32>,
    pub oom_killed: bool,
    pub infra_suspect: bool,
}

impl FlakeInfraContext {
    /// Build context from optional PSI averages and OOM/pressure flags.
    pub fn from_psi_and_oom(
        cpu_avg10: Option<f64>,
        mem_avg10: Option<f64>,
        oom_killed: bool,
        pressure_elevated: bool,
    ) -> Self {
        let psi_cpu_some_pct_x100 = clamp_psi_x100(cpu_avg10);
        let psi_mem_some_pct_x100 = clamp_psi_x100(mem_avg10);
        let psi_elevated = if cfg!(windows) {
            false
        } else {
            cpu_avg10.is_some_and(|cpu| cpu.is_finite() && cpu >= crate::governor::psi::CPU_WARN)
                || mem_avg10
                    .is_some_and(|mem| mem.is_finite() && mem >= crate::governor::psi::MEM_WARN)
        };
        Self {
            psi_cpu_some_pct_x100,
            psi_mem_some_pct_x100,
            oom_killed,
            infra_suspect: oom_killed || pressure_elevated || psi_elevated,
        }
    }
}

fn clamp_psi_x100(value: Option<f64>) -> Option<u32> {
    let value = value?;
    if !value.is_finite() {
        return None;
    }
    Some((value.clamp(0.0, 100.0) * 100.0).round() as u32)
}

/// `exit_code` and `killed` copied from `runner_sandbox::WorkerOutcome`.
///
/// Core does not depend on the sandbox crate. Read the outcome, copy
/// these two fields, drop the outcome, then lock the supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerOutcomeFields {
    pub exit_code: Option<i32>,
    pub killed: bool,
}

/// One telemetry line copied from `runner_telemetry::LogEvent`.
///
/// Read the event (or a tail excerpt) before the supervisor lock.
/// Level is the lowercase severity string (`info`, `warn`, `error`);
/// the tracker does not depend on the telemetry enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlakeLogEvent {
    pub ts_unix_ms: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

/// One finished-job observation, before redaction and capping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlakeInput {
    pub job_name: String,
    pub repo_slug: String,
    pub passed: bool,
    pub outcome: WorkerOutcomeFields,
    pub revision: Option<String>,
    pub ts_unix_ms: u64,
    pub log_events: Vec<FlakeLogEvent>,
    /// Captured stdout/stderr tail. Split on newlines, then redacted
    /// and capped together with [`Self::log_events`].
    pub tail: Option<String>,
    pub sandbox_tier: Option<String>,
    pub egress: Option<String>,
    infra: FlakeInfraContext,
}

impl FlakeInput {
    /// Outcome fields already copied off the worker. No I/O.
    pub fn from_worker(
        job_name: impl Into<String>,
        repo_slug: impl Into<String>,
        passed: bool,
        outcome: WorkerOutcomeFields,
        revision: Option<String>,
        ts_unix_ms: u64,
    ) -> Self {
        Self {
            job_name: job_name.into(),
            repo_slug: repo_slug.into(),
            passed,
            outcome,
            revision,
            ts_unix_ms,
            log_events: Vec::new(),
            tail: None,
            sandbox_tier: None,
            egress: None,
            infra: FlakeInfraContext::default(),
        }
    }

    /// Attach log lines and an optional tail. The strings are copied;
    /// the caller can drop the telemetry ring after this returns.
    pub fn with_logs(mut self, events: Vec<FlakeLogEvent>, tail: Option<String>) -> Self {
        self.log_events = events;
        self.tail = tail;
        self
    }

    /// Attach the sandbox tier and egress verdict labels, when known.
    pub fn with_verdict(mut self, sandbox_tier: Option<String>, egress: Option<String>) -> Self {
        self.sandbox_tier = sandbox_tier;
        self.egress = egress;
        self
    }

    /// Attach failure-time PSI/OOM context copied before the supervisor lock.
    pub fn with_infra_context(mut self, ctx: FlakeInfraContext) -> Self {
        self.infra = ctx;
        self
    }
}

/// One redacted log line retained on a sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlakeLogLine {
    pub ts_unix_ms: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

/// One stored outcome. Secrets in the text fields are already removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlakeSample {
    pub job_name: String,
    pub repo_slug: String,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub killed: bool,
    pub revision: Option<String>,
    pub ts_unix_ms: u64,
    pub logs: Vec<FlakeLogLine>,
    pub sandbox_tier: Option<String>,
    pub egress: Option<String>,
    #[serde(default)]
    pub psi_cpu_some_pct_x100: Option<u32>,
    #[serde(default)]
    pub psi_mem_some_pct_x100: Option<u32>,
    #[serde(default)]
    pub oom_killed: bool,
    #[serde(default)]
    pub infra_suspect: bool,
}

/// SPRT classification of the clean fail rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SprtVerdict {
    Stable,
    Unstable,
    Inconclusive,
}

/// Computed view of one job's retained samples, oldest sample first.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FlakeJobView {
    pub job_name: String,
    pub repo_slug: String,
    pub sample_count: usize,
    pub pass_count: u64,
    pub fail_count: u64,
    pub transitions: u64,
    /// `pass_count > 0 && fail_count > 0` on the retained samples.
    pub flaky: bool,
    /// `transitions / (samples - 1)` when `samples >= 2`, else `0.0`.
    pub flake_score: f64,
    /// Revision on the passing side of the newest pass-then-fail edge
    /// whose two revisions are both present.
    pub last_good_revision: Option<String>,
    /// Revision on the failing side of that same edge.
    pub first_bad_revision: Option<String>,
    pub timeline: Vec<FlakeSample>,
    pub clean_sample_count: usize,
    pub infra_filtered_count: usize,
    pub wilson_fail_low: f64,
    pub wilson_fail_high: f64,
    pub sprt_llr: f64,
    pub sprt_verdict: SprtVerdict,
}

/// FIFO of per-job sample rings.
#[derive(Debug, Clone, Default)]
pub struct FlakeTracker {
    /// Oldest job key at the front. A new sample moves its key to the back.
    order: VecDeque<(String, String)>,
    jobs: HashMap<(String, String), VecDeque<FlakeSample>>,
}

impl FlakeTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert one sample. Evicts the oldest job past [`MAX_FLAKE_JOBS`]
    /// and the oldest sample past [`MAX_SAMPLES_PER_JOB`]. No I/O.
    pub fn record(&mut self, input: FlakeInput) {
        let sample = input.into_sample();
        let key = (sample.repo_slug.clone(), sample.job_name.clone());
        if let Some(pos) = self.order.iter().position(|existing| existing == &key) {
            self.order.remove(pos);
        }
        self.order.push_back(key.clone());
        {
            let bucket = self.jobs.entry(key).or_default();
            bucket.push_back(sample);
            while bucket.len() > MAX_SAMPLES_PER_JOB {
                bucket.pop_front();
            }
        }
        while self.order.len() > MAX_FLAKE_JOBS {
            if let Some(old) = self.order.pop_front() {
                self.jobs.remove(&old);
            }
        }
    }

    /// Retained series matching both filters (each `None` is a wildcard).
    /// Oldest tracked job first. No I/O.
    pub fn snapshot(&self, job_name: Option<&str>, repo_slug: Option<&str>) -> Vec<FlakeJobView> {
        self.order
            .iter()
            .filter(|key| key_matches(key, job_name, repo_slug))
            .filter_map(|key| self.jobs.get(key))
            .filter(|samples| !samples.is_empty())
            .map(summarize)
            .collect()
    }

    /// Load a tracker from `path` without taking [`crate::auth::store::StoreLock`].
    pub fn load_from_path_unlocked(path: &Path) -> io::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(err) => return Err(err),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "flake store must be a regular file",
                ));
            }
            Ok(_) => {}
        }
        let text = std::fs::read_to_string(path)?;
        let file: FlakeStoreFile = serde_json::from_str(&text).map_err(|err| {
            io::Error::new(io::ErrorKind::InvalidData, format!("flake store: {err}"))
        })?;
        if file.version != FLAKE_STORE_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("flake store version {} is unsupported", file.version),
            ));
        }
        Ok(Self::from_store(file))
    }

    /// Load a tracker from `path`. Missing files yield an empty tracker.
    pub fn load_from_path(path: &Path) -> io::Result<Self> {
        Self::load_from_path_unlocked(path)
    }

    /// Persist this tracker under [`crate::auth::store::StoreLock`].
    pub fn save_to_path(&self, path: &Path) -> io::Result<()> {
        ensure_parent_dir(path)?;
        let _guard = crate::auth::store::acquire_path_lock(path)?;
        self.write_unlocked(path)
    }

    /// Merge this tracker with the on-disk store and persist the result.
    /// The path lock is acquired once for the whole read-modify-write.
    pub fn merge_and_save(&self, path: &Path) -> io::Result<Self> {
        ensure_parent_dir(path)?;
        let _guard = crate::auth::store::acquire_path_lock(path)?;
        let disk = Self::load_from_path_unlocked(path)?;
        let merged = disk.merged_with(self);
        merged.write_unlocked(path)?;
        Ok(merged)
    }

    fn from_store(file: FlakeStoreFile) -> Self {
        let mut tracker = Self::new();
        for entry in file.jobs.into_iter().take(MAX_FLAKE_JOBS) {
            let key = (entry.repo_slug, entry.job_name);
            if tracker.jobs.contains_key(&key) {
                continue;
            }
            let mut samples: VecDeque<FlakeSample> = entry.samples.into();
            while samples.len() > MAX_SAMPLES_PER_JOB {
                samples.pop_front();
            }
            if samples.is_empty() {
                continue;
            }
            tracker.order.push_back(key.clone());
            tracker.jobs.insert(key, samples);
        }
        tracker
    }

    fn to_store(&self) -> FlakeStoreFile {
        let jobs = self
            .order
            .iter()
            .filter_map(|key| {
                self.jobs.get(key).map(|samples| FlakeJobEntry {
                    repo_slug: key.0.clone(),
                    job_name: key.1.clone(),
                    samples: samples.iter().cloned().collect(),
                })
            })
            .collect();
        FlakeStoreFile {
            version: FLAKE_STORE_VERSION,
            jobs,
        }
    }

    fn write_unlocked(&self, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.to_store()).map_err(|err| {
            io::Error::new(io::ErrorKind::InvalidData, format!("flake store: {err}"))
        })?;
        crate::auth::store::atomic_private_write(path, &bytes)
    }

    fn merged_with(&self, other: &Self) -> Self {
        let mut merged = self.clone();
        for key in &other.order {
            let Some(incoming) = other.jobs.get(key) else {
                continue;
            };
            if let Some(pos) = merged.order.iter().position(|existing| existing == key) {
                merged.order.remove(pos);
            }
            merged.order.push_back(key.clone());
            let bucket = merged.jobs.entry(key.clone()).or_default();
            type SampleKey = (u64, bool, Option<i32>, bool, Option<String>);
            let mut seen: HashSet<SampleKey> = bucket
                .iter()
                .map(|sample| {
                    (
                        sample.ts_unix_ms,
                        sample.passed,
                        sample.exit_code,
                        sample.killed,
                        sample.revision.clone(),
                    )
                })
                .collect();
            for sample in incoming {
                let stamp = (
                    sample.ts_unix_ms,
                    sample.passed,
                    sample.exit_code,
                    sample.killed,
                    sample.revision.clone(),
                );
                if seen.insert(stamp) {
                    bucket.push_back(sample.clone());
                }
            }
            let mut ordered: Vec<FlakeSample> = bucket.drain(..).collect();
            ordered.sort_by_key(|sample| sample.ts_unix_ms);
            if ordered.len() > MAX_SAMPLES_PER_JOB {
                let drop = ordered.len() - MAX_SAMPLES_PER_JOB;
                ordered.drain(0..drop);
            }
            *bucket = ordered.into();
        }
        while merged.order.len() > MAX_FLAKE_JOBS {
            if let Some(old) = merged.order.pop_front() {
                merged.jobs.remove(&old);
            }
        }
        merged
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct FlakeStoreFile {
    version: u32,
    jobs: Vec<FlakeJobEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FlakeJobEntry {
    repo_slug: String,
    job_name: String,
    samples: Vec<FlakeSample>,
}

fn ensure_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Wilson 95% interval for a binomial fail rate. `(0, 0)` when `total == 0`.
pub fn wilson_interval_95(failures: u64, total: u64) -> (f64, f64) {
    if total == 0 {
        return (0.0, 0.0);
    }
    let n = total as f64;
    let p = failures as f64 / n;
    let z2 = WILSON_Z_95 * WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let centre = p + z2 / (2.0 * n);
    let margin = WILSON_Z_95 * ((p * (1.0 - p) / n) + z2 / (4.0 * n * n)).sqrt();
    (
        ((centre - margin) / denom).clamp(0.0, 1.0),
        ((centre + margin) / denom).clamp(0.0, 1.0),
    )
}

/// Wald SPRT of H0: p = 0.05 versus H1: p = 0.25.
pub fn wald_sprt(failures: u64, total: u64) -> (f64, SprtVerdict) {
    let upper = ((1.0 - SPRT_BETA) / SPRT_ALPHA).ln();
    let lower = (SPRT_BETA / (1.0 - SPRT_ALPHA)).ln();
    if total == 0 {
        return (0.0, SprtVerdict::Inconclusive);
    }
    let successes = total.saturating_sub(failures);
    let llr = (failures as f64) * (SPRT_P1 / SPRT_P0).ln()
        + (successes as f64) * ((1.0 - SPRT_P1) / (1.0 - SPRT_P0)).ln();
    let verdict = if llr >= upper {
        SprtVerdict::Unstable
    } else if llr <= lower {
        SprtVerdict::Stable
    } else {
        SprtVerdict::Inconclusive
    };
    (llr, verdict)
}

fn key_matches(key: &(String, String), job_name: Option<&str>, repo_slug: Option<&str>) -> bool {
    let (repo, job) = key;
    if let Some(name) = job_name {
        if job != name {
            return false;
        }
    }
    if let Some(slug) = repo_slug {
        if repo != slug {
            return false;
        }
    }
    true
}

fn summarize(samples: &VecDeque<FlakeSample>) -> FlakeJobView {
    let timeline: Vec<FlakeSample> = samples.iter().cloned().collect();
    let (pass_count, fail_count, transitions) = counts(&timeline);
    let sample_count = timeline.len();
    let flake_score = if sample_count >= 2 {
        transitions as f64 / (sample_count - 1) as f64
    } else {
        0.0
    };
    let (last_good_revision, first_bad_revision) = bisect_hints(&timeline);
    let (job_name, repo_slug) = timeline
        .first()
        .map(|sample| (sample.job_name.clone(), sample.repo_slug.clone()))
        .unwrap_or_default();
    let clean: Vec<&FlakeSample> = timeline
        .iter()
        .filter(|sample| !sample.infra_suspect)
        .collect();
    let clean_sample_count = clean.len();
    let infra_filtered_count = sample_count.saturating_sub(clean_sample_count);
    let clean_failures = clean.iter().filter(|sample| !sample.passed).count() as u64;
    let (wilson_fail_low, wilson_fail_high) =
        wilson_interval_95(clean_failures, clean_sample_count as u64);
    let (sprt_llr, sprt_verdict) = wald_sprt(clean_failures, clean_sample_count as u64);
    FlakeJobView {
        job_name,
        repo_slug,
        sample_count,
        pass_count,
        fail_count,
        transitions,
        flaky: pass_count > 0 && fail_count > 0,
        flake_score,
        last_good_revision,
        first_bad_revision,
        timeline,
        clean_sample_count,
        infra_filtered_count,
        wilson_fail_low,
        wilson_fail_high,
        sprt_llr,
        sprt_verdict,
    }
}

fn counts(samples: &[FlakeSample]) -> (u64, u64, u64) {
    let mut pass_count = 0u64;
    let mut fail_count = 0u64;
    let mut transitions = 0u64;
    for (index, sample) in samples.iter().enumerate() {
        if sample.passed {
            pass_count += 1;
        } else {
            fail_count += 1;
        }
        if index > 0 && samples[index - 1].passed != sample.passed {
            transitions += 1;
        }
    }
    (pass_count, fail_count, transitions)
}

/// Newest adjacent pass→fail pair that carries both revisions.
fn bisect_hints(samples: &[FlakeSample]) -> (Option<String>, Option<String>) {
    if samples.len() < 2 {
        return (None, None);
    }
    for index in (1..samples.len()).rev() {
        let previous = &samples[index - 1];
        let current = &samples[index];
        if previous.passed && !current.passed {
            if let (Some(good), Some(bad)) = (&previous.revision, &current.revision) {
                return (Some(good.clone()), Some(bad.clone()));
            }
        }
    }
    (None, None)
}

impl FlakeInput {
    fn into_sample(self) -> FlakeSample {
        let mut logs = Vec::new();
        for event in self.log_events {
            logs.push(FlakeLogLine {
                ts_unix_ms: event.ts_unix_ms,
                level: clean_label(&event.level),
                source: clean_label(&event.source),
                message: clean_line(&event.message),
            });
        }
        if let Some(tail) = self.tail {
            for (index, line) in tail.split('\n').enumerate() {
                let line = line.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                let extra = index as u64;
                logs.push(FlakeLogLine {
                    ts_unix_ms: self.ts_unix_ms.saturating_add(extra),
                    level: "info".to_string(),
                    source: "tail".to_string(),
                    message: clean_line(line),
                });
            }
        }
        if logs.len() > MAX_LOG_EXCERPTS {
            let drop_count = logs.len() - MAX_LOG_EXCERPTS;
            logs.drain(0..drop_count);
        }
        FlakeSample {
            job_name: clean_label(&self.job_name),
            repo_slug: clean_label(&self.repo_slug),
            passed: self.passed,
            exit_code: self.outcome.exit_code,
            killed: self.outcome.killed,
            revision: clean_optional(self.revision),
            ts_unix_ms: self.ts_unix_ms,
            logs,
            sandbox_tier: clean_optional(self.sandbox_tier),
            egress: clean_optional(self.egress),
            psi_cpu_some_pct_x100: self.infra.psi_cpu_some_pct_x100,
            psi_mem_some_pct_x100: self.infra.psi_mem_some_pct_x100,
            oom_killed: self.infra.oom_killed,
            infra_suspect: self.infra.infra_suspect,
        }
    }
}

fn clean_optional(value: Option<String>) -> Option<String> {
    let cleaned = clean_label(&value?);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn clean_label(value: &str) -> String {
    cap_chars(&redact_log_text(value.trim()), MAX_LABEL_CHARS)
}

fn clean_line(value: &str) -> String {
    cap_chars(&redact_log_text(value), MAX_LOG_LINE_CHARS)
}

fn cap_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    text.chars().take(max_chars).collect()
}

/// Replace known credential prefixes with `[redacted]`.
///
/// The literal secret is not available here (unlike
/// [`crate::mesh::cloud::redact::redact_secrets`], which substitutes a
/// caller-supplied value). The same replacement token is used, and the
/// scan covers `ghp_`, `gho_`, `github_pat_`, `xox`, `Bearer `, `AKIA`,
/// and `RUNNER_AUDIT_SECRET=` values so a log tail cannot persist them.
pub fn redact_log_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(skip) = secret_span(rest).filter(|skip| rest.is_char_boundary(*skip)) {
            out.push_str("[redacted]");
            rest = &rest[skip..];
            continue;
        }
        match rest.chars().next() {
            Some(ch) => {
                out.push(ch);
                let next = ch.len_utf8();
                if rest.is_char_boundary(next) {
                    rest = &rest[next..];
                } else {
                    break;
                }
            }
            None => break,
        }
    }
    out
}

fn secret_span(text: &str) -> Option<usize> {
    const HEADS: &[&str] = &[
        "github_pat_",
        "ghp_",
        "gho_",
        "xox",
        "Bearer ",
        "AKIA",
        "RUNNER_AUDIT_SECRET=",
    ];
    for head in HEADS {
        if let Some(after) = text.strip_prefix(head) {
            let value_len = match *head {
                "Bearer " | "RUNNER_AUDIT_SECRET=" => until_whitespace(after),
                _ => token_len(after),
            };
            return Some(head.len() + value_len);
        }
    }
    None
}

fn until_whitespace(text: &str) -> usize {
    text.find(char::is_whitespace).unwrap_or(text.len())
}

fn token_len(text: &str) -> usize {
    text.bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-')
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(exit_code: Option<i32>, killed: bool) -> WorkerOutcomeFields {
        WorkerOutcomeFields { exit_code, killed }
    }

    fn sample(
        passed: bool,
        revision: Option<&str>,
        ts: u64,
        exit_code: Option<i32>,
        killed: bool,
    ) -> FlakeInput {
        FlakeInput::from_worker(
            "test",
            "acme/app",
            passed,
            outcome(exit_code, killed),
            revision.map(str::to_string),
            ts,
        )
    }

    fn assert_score(got: f64, expect: f64) {
        assert!((got - expect).abs() < 1e-9, "flake_score {got} != {expect}");
    }

    #[test]
    fn score_is_zero_for_a_single_sample() {
        let mut tracker = FlakeTracker::new();
        tracker.record(sample(true, Some("abc"), 1, Some(0), false));
        let view = &tracker.snapshot(Some("test"), Some("acme/app"))[0];
        assert_eq!(view.sample_count, 1);
        assert_eq!(view.pass_count, 1);
        assert_eq!(view.fail_count, 0);
        assert_eq!(view.transitions, 0);
        assert!(!view.flaky);
        assert_score(view.flake_score, 0.0);
        assert_eq!(view.last_good_revision, None);
        assert_eq!(view.first_bad_revision, None);
        assert_eq!(view.timeline[0].exit_code, Some(0));
        assert!(!view.timeline[0].killed);
    }

    #[test]
    fn score_counts_adjacent_transitions() {
        let mut tracker = FlakeTracker::new();
        // pass, pass, fail, fail → one transition, score 1/3.
        for (index, passed) in [true, true, false, false].into_iter().enumerate() {
            let ts = u64::try_from(index).unwrap_or(0);
            tracker.record(sample(passed, None, ts, Some(i32::from(!passed)), false));
        }
        let view = &tracker.snapshot(None, None)[0];
        assert_eq!(view.pass_count, 2);
        assert_eq!(view.fail_count, 2);
        assert_eq!(view.transitions, 1);
        assert!(view.flaky);
        assert_score(view.flake_score, 1.0 / 3.0);
        // All-fail series is not flaky and scores 0.
        let mut steady = FlakeTracker::new();
        steady.record(sample(false, None, 1, Some(1), true));
        steady.record(sample(false, None, 2, Some(1), false));
        let steady = &steady.snapshot(Some("test"), None)[0];
        assert!(!steady.flaky);
        assert_eq!(steady.transitions, 0);
        assert_score(steady.flake_score, 0.0);
        assert!(steady.timeline[0].killed);
    }

    #[test]
    fn bisect_hints_use_the_newest_pass_to_fail_edge() {
        let mut tracker = FlakeTracker::new();
        let steps = [
            (true, Some("good-1")),
            (false, Some("bad-1")),
            (true, Some("good-2")),
            (false, Some("bad-2")),
        ];
        for (index, (passed, revision)) in steps.into_iter().enumerate() {
            let ts = u64::try_from(index).unwrap_or(0);
            tracker.record(sample(passed, revision, ts, Some(0), false));
        }
        let view = &tracker.snapshot(Some("test"), Some("acme/app"))[0];
        assert_eq!(view.transitions, 3);
        assert_score(view.flake_score, 1.0);
        assert_eq!(view.last_good_revision.as_deref(), Some("good-2"));
        assert_eq!(view.first_bad_revision.as_deref(), Some("bad-2"));
    }

    #[test]
    fn bisect_skips_edges_missing_a_revision() {
        let mut tracker = FlakeTracker::new();
        tracker.record(sample(true, Some("good-1"), 1, Some(0), false));
        tracker.record(sample(false, Some("bad-1"), 2, Some(1), false));
        tracker.record(sample(true, Some("good-2"), 3, Some(0), false));
        tracker.record(sample(false, None, 4, Some(1), false));
        let view = &tracker.snapshot(None, Some("acme/app"))[0];
        assert_eq!(view.last_good_revision.as_deref(), Some("good-1"));
        assert_eq!(view.first_bad_revision.as_deref(), Some("bad-1"));

        let mut missing = FlakeTracker::new();
        missing.record(sample(true, None, 1, Some(0), false));
        missing.record(sample(false, Some("bad-only"), 2, Some(1), false));
        let missing = &missing.snapshot(Some("test"), Some("acme/app"))[0];
        assert!(missing.flaky);
        assert_eq!(missing.last_good_revision, None);
        assert_eq!(missing.first_bad_revision, None);
    }

    #[test]
    fn samples_evict_oldest_at_the_cap() {
        let mut tracker = FlakeTracker::new();
        for index in 0..=MAX_SAMPLES_PER_JOB {
            let ts = u64::try_from(index).unwrap_or(0);
            tracker.record(sample(index % 2 == 0, Some("rev"), ts, Some(0), false));
        }
        let view = &tracker.snapshot(Some("test"), Some("acme/app"))[0];
        assert_eq!(view.sample_count, MAX_SAMPLES_PER_JOB);
        assert_eq!(
            view.timeline.first().map(|sample| sample.ts_unix_ms),
            Some(1)
        );
        assert_eq!(
            view.timeline.last().map(|sample| sample.ts_unix_ms),
            Some(u64::try_from(MAX_SAMPLES_PER_JOB).unwrap_or(0))
        );
    }

    #[test]
    fn jobs_evict_oldest_and_rerecord_refreshes_fifo() {
        let mut tracker = FlakeTracker::new();
        for index in 0..MAX_FLAKE_JOBS {
            tracker.record(FlakeInput::from_worker(
                format!("job-{index}"),
                "acme/app",
                true,
                outcome(Some(0), false),
                None,
                u64::try_from(index).unwrap_or(0),
            ));
        }
        // Re-recording job-0 moves it to the back, same as MAX_TRACKED_JOBS.
        tracker.record(FlakeInput::from_worker(
            "job-0",
            "acme/app",
            false,
            outcome(Some(1), false),
            Some("bad".to_string()),
            1_000,
        ));
        tracker.record(FlakeInput::from_worker(
            "job-new",
            "acme/app",
            true,
            outcome(Some(0), false),
            None,
            1_001,
        ));
        let views = tracker.snapshot(None, Some("acme/app"));
        let names: Vec<&str> = views.iter().map(|view| view.job_name.as_str()).collect();
        assert_eq!(names.len(), MAX_FLAKE_JOBS);
        assert!(!names.contains(&"job-1"));
        assert_eq!(names.last(), Some(&"job-new"));
        assert!(names.contains(&"job-0"));
        let refreshed = tracker
            .snapshot(Some("job-0"), Some("acme/app"))
            .pop()
            .expect("refreshed job");
        assert_eq!(refreshed.sample_count, 2);
        assert!(refreshed.flaky);
        // The passing sample has no revision, so the edge is not a hint.
        assert_eq!(refreshed.timeline[1].revision.as_deref(), Some("bad"));
        assert_eq!(refreshed.first_bad_revision, None);
    }

    #[test]
    fn logs_are_redacted_capped_and_never_store_credentials() {
        let secret_tail = "\
prefix ghp_SUPERSECRETTOKEN gho_OAUTHTOKEN \
github_pat_FINEGRAINED xoxb-111-secret \
Bearer bearer-token AKIAIOSFODNN7EXAMPLE \
RUNNER_AUDIT_SECRET=hunter2 tail";
        let mut events = Vec::new();
        for index in 0..10 {
            events.push(FlakeLogEvent {
                ts_unix_ms: u64::try_from(index).unwrap_or(0),
                level: "error".to_string(),
                source: "worker".to_string(),
                message: format!("line-{index} ghp_LINESECRET"),
            });
        }
        let mut tracker = FlakeTracker::new();
        tracker.record(
            sample(false, Some("rev"), 5, Some(1), true)
                .with_logs(events, Some(secret_tail.to_string())),
        );
        let view = tracker.snapshot(None, None).pop().expect("job");
        let logs = &view.timeline[0].logs;
        assert_eq!(logs.len(), MAX_LOG_EXCERPTS);
        // Events 0 and 1 dropped; the tail is the newest retained line.
        assert_eq!(logs[0].message, "line-3 [redacted]");
        assert_eq!(logs.last().map(|line| line.source.as_str()), Some("tail"));
        let rendered = format!("{logs:?}");
        for leaked in [
            "ghp_",
            "gho_",
            "github_pat_",
            "xoxb-",
            "bearer-token",
            "AKIAIOSFODNN7EXAMPLE",
            "hunter2",
            "SUPERSECRETTOKEN",
            "LINESECRET",
        ] {
            assert!(!rendered.contains(leaked), "leaked {leaked} in {rendered}");
        }
        assert!(rendered.contains("[redacted]"));

        let long = format!("start {} ghp_SECRET end", "b".repeat(600));
        let capped = clean_line(&long);
        assert_eq!(capped.chars().count(), MAX_LOG_LINE_CHARS);
        assert!(!capped.contains("ghp_"));
        assert!(!capped.contains("SECRET"));
        assert!(capped.starts_with("start "));
    }

    #[test]
    fn supervisor_record_and_snapshot_do_not_read_io() {
        let mut state = crate::governor::supervisor::SupervisorState::new();
        state.record_flake(
            FlakeInput::from_worker(
                "unit",
                "acme/app",
                true,
                outcome(Some(0), false),
                Some("aaa".to_string()),
                10,
            )
            .with_verdict(Some("microvm".to_string()), Some("ebpf".to_string()))
            .with_logs(
                vec![FlakeLogEvent {
                    ts_unix_ms: 10,
                    level: "info".to_string(),
                    source: "worker".to_string(),
                    message: "ok Bearer leaked-token".to_string(),
                }],
                None,
            ),
        );
        state.record_flake(FlakeInput::from_worker(
            "unit",
            "acme/app",
            false,
            outcome(Some(2), true),
            Some("bbb".to_string()),
            11,
        ));
        let view = state
            .flake_snapshot(Some("unit"), Some("acme/app"))
            .pop()
            .expect("series");
        assert_eq!(view.last_good_revision.as_deref(), Some("aaa"));
        assert_eq!(view.first_bad_revision.as_deref(), Some("bbb"));
        assert_score(view.flake_score, 1.0);
        assert_eq!(view.timeline[0].sandbox_tier.as_deref(), Some("microvm"));
        assert_eq!(view.timeline[0].egress.as_deref(), Some("ebpf"));
        assert_eq!(view.timeline[1].exit_code, Some(2));
        assert!(view.timeline[1].killed);
        let debug = format!("{view:?}");
        assert!(!debug.contains("leaked-token"));
        assert!(debug.contains("[redacted]"));
        assert!(state.flake_snapshot(Some("missing"), None).is_empty());
    }

    #[test]
    fn infra_samples_stay_in_timeline_but_leave_clean_stats() {
        let mut tracker = FlakeTracker::new();
        tracker.record(sample(true, Some("ok"), 1, Some(0), false));
        tracker.record(
            sample(false, Some("oom"), 2, Some(137), true).with_infra_context(
                FlakeInfraContext::from_psi_and_oom(Some(1.0), Some(1.0), true, false),
            ),
        );
        tracker.record(
            sample(false, Some("psi"), 3, Some(1), false).with_infra_context(
                FlakeInfraContext::from_psi_and_oom(Some(25.0), Some(1.0), false, cfg!(windows)),
            ),
        );
        assert_eq!(
            FlakeInfraContext::from_psi_and_oom(Some(25.0), Some(1.0), false, false).infra_suspect,
            !cfg!(windows)
        );
        let view = &tracker.snapshot(Some("test"), Some("acme/app"))[0];
        assert_eq!(view.sample_count, 3);
        assert_eq!(view.timeline.len(), 3);
        assert_eq!(view.clean_sample_count, 1);
        assert_eq!(view.infra_filtered_count, 2);
        assert_eq!(view.fail_count, 2);
        assert!(view.timeline[1].oom_killed);
        assert!(view.timeline[2].infra_suspect);
        let (low, high) = wilson_interval_95(0, 1);
        assert!((view.wilson_fail_low - low).abs() < 1e-12);
        assert!((view.wilson_fail_high - high).abs() < 1e-12);
    }

    #[test]
    fn wilson_bounds_cover_empty_and_extreme_rates() {
        assert_eq!(wilson_interval_95(0, 0), (0.0, 0.0));
        let (low0, high0) = wilson_interval_95(0, 20);
        assert!(low0 >= 0.0 && high0 < 0.2 && high0 > 0.0);
        let (low5, high5) = wilson_interval_95(5, 20);
        assert!(low5 < 0.25 && high5 > 0.25);
        let (low20, high20) = wilson_interval_95(20, 20);
        assert!(low20 > 0.8 && high20 <= 1.0);
    }

    #[test]
    fn sprt_classifies_stable_unstable_and_inconclusive() {
        let (_, stable) = wald_sprt(0, 80);
        assert_eq!(stable, SprtVerdict::Stable);
        let (_, unstable) = wald_sprt(20, 20);
        assert_eq!(unstable, SprtVerdict::Unstable);
        let (_, mid) = wald_sprt(1, 8);
        assert_eq!(mid, SprtVerdict::Inconclusive);
        let (_, empty) = wald_sprt(0, 0);
        assert_eq!(empty, SprtVerdict::Inconclusive);
    }

    #[test]
    fn save_load_round_trip_preserves_fifo_and_caps() {
        let dir = crate::test_support::TempDir::new("flake-store").unwrap();
        let path = dir.path().join("flakes.json");
        let mut tracker = FlakeTracker::new();
        tracker.record(FlakeInput::from_worker(
            "job-a",
            "acme/app",
            true,
            outcome(Some(0), false),
            Some("a".to_string()),
            1,
        ));
        tracker.record(FlakeInput::from_worker(
            "job-b",
            "acme/app",
            false,
            outcome(Some(1), false),
            Some("b".to_string()),
            2,
        ));
        tracker.save_to_path(&path).unwrap();
        let loaded = FlakeTracker::load_from_path(&path).unwrap();
        let views = loaded.snapshot(None, Some("acme/app"));
        assert_eq!(views.len(), 2);
        assert_eq!(views[0].job_name, "job-a");
        assert_eq!(views[1].job_name, "job-b");
        assert_eq!(views[1].timeline[0].revision.as_deref(), Some("b"));
    }

    #[test]
    fn load_fails_closed_on_corrupt_json_and_bad_version() {
        let dir = crate::test_support::TempDir::new("flake-bad").unwrap();
        let corrupt = dir.path().join("corrupt.json");
        std::fs::write(&corrupt, b"{not json").unwrap();
        assert!(FlakeTracker::load_from_path(&corrupt).is_err());
        let versioned = dir.path().join("v99.json");
        std::fs::write(&versioned, br#"{"version":99,"jobs":[]}"#).unwrap();
        let err = FlakeTracker::load_from_path(&versioned).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            FlakeTracker::load_from_path(&dir.path().join("missing.json"))
                .unwrap()
                .snapshot(None, None)
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_symlink_store() {
        let dir = crate::test_support::TempDir::new("flake-link").unwrap();
        let target = dir.path().join("real.json");
        std::fs::write(&target, br#"{"version":1,"jobs":[]}"#).unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(FlakeTracker::load_from_path(&link).is_err());
    }

    #[test]
    fn merge_and_save_dedups_identical_samples() {
        let dir = crate::test_support::TempDir::new("flake-merge").unwrap();
        let path = dir.path().join("flakes.json");
        let mut first = FlakeTracker::new();
        first.record(sample(true, Some("rev"), 10, Some(0), false));
        first.save_to_path(&path).unwrap();
        let mut second = FlakeTracker::new();
        second.record(sample(true, Some("rev"), 10, Some(0), false));
        second.record(sample(false, Some("bad"), 11, Some(1), false));
        let merged = second.merge_and_save(&path).unwrap();
        let view = &merged.snapshot(Some("test"), Some("acme/app"))[0];
        assert_eq!(view.sample_count, 2);
        assert_eq!(view.timeline[0].ts_unix_ms, 10);
        assert_eq!(view.timeline[1].ts_unix_ms, 11);
        let reloaded = FlakeTracker::load_from_path(&path).unwrap();
        assert_eq!(
            reloaded.snapshot(Some("test"), Some("acme/app"))[0].sample_count,
            2
        );
    }
}

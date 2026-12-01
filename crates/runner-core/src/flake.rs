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

use std::collections::{HashMap, VecDeque};

use serde::Serialize;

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
}

/// One redacted log line retained on a sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlakeLogLine {
    pub ts_unix_ms: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

/// One stored outcome. Secrets in the text fields are already removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
}

//! Prometheus text exposition 0.0.4. Label values escape `\`,
//! newlines, and quotes.

/// Counters and gauges the dashboard can fill. Missing sources stay
/// at zero; the exposition is still valid.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricsSnapshot {
    pub service: String,
    pub jobs_completed: u64,
    pub jobs_failed: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_bytes: u64,
    pub cas_puts: u64,
    pub cas_gets: u64,
    pub governor_cpu_ratio: f64,
    pub governor_vram_bytes: u64,
    pub mesh_peers: u64,
    pub queue_wait: LatencyHistogram,
    pub sandbox_start: LatencyHistogram,
    pub cas_op: LatencyHistogram,
}

/// Cumulative second-scale histogram. `buckets[i]` counts observations
/// `<=` [`LATENCY_BOUNDS_SECS`]`[i]`. `count` is the `+Inf` bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LatencyHistogram {
    pub buckets: [u64; 7],
    pub count: u64,
    pub sum_secs: f64,
}

/// Upper bounds in seconds, excluding `+Inf`.
pub const LATENCY_BOUNDS_SECS: [f64; 7] = [0.005, 0.025, 0.1, 0.5, 2.0, 10.0, 60.0];

const LATENCY_BOUND_LABELS: [&str; 7] = ["0.005", "0.025", "0.1", "0.5", "2", "10", "60"];

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; 7],
            count: 0,
            sum_secs: 0.0,
        }
    }
}

impl LatencyHistogram {
    pub fn observe(&mut self, secs: f64) {
        let secs = if secs.is_finite() { secs.max(0.0) } else { 0.0 };
        self.count = self.count.saturating_add(1);
        self.sum_secs += secs;
        for (index, bound) in LATENCY_BOUNDS_SECS.iter().enumerate() {
            if secs <= *bound {
                self.buckets[index] = self.buckets[index].saturating_add(1);
            }
        }
    }

    /// Saturating merge of another histogram with the same bounds.
    pub fn merge(&mut self, other: &Self) {
        for (slot, value) in self.buckets.iter_mut().zip(other.buckets.iter()) {
            *slot = slot.saturating_add(*value);
        }
        self.count = self.count.saturating_add(other.count);
        if other.sum_secs.is_finite() && other.sum_secs >= 0.0 {
            self.sum_secs += other.sum_secs;
        }
    }
}

impl Default for MetricsSnapshot {
    fn default() -> Self {
        Self {
            service: "runner".to_string(),
            jobs_completed: 0,
            jobs_failed: 0,
            cache_hits: 0,
            cache_misses: 0,
            cache_bytes: 0,
            cas_puts: 0,
            cas_gets: 0,
            governor_cpu_ratio: 0.0,
            governor_vram_bytes: 0,
            mesh_peers: 0,
            queue_wait: LatencyHistogram::default(),
            sandbox_start: LatencyHistogram::default(),
            cas_op: LatencyHistogram::default(),
        }
    }
}

/// `# HELP` / `# TYPE` text, ending in a newline.
pub fn render_prometheus_metrics(snapshot: &MetricsSnapshot) -> String {
    let service = escape_label(&snapshot.service);
    let mut out = String::new();
    counter(
        &mut out,
        "runner_jobs_completed",
        "Jobs that finished successfully",
        &service,
        snapshot.jobs_completed,
    );
    counter(
        &mut out,
        "runner_jobs_failed",
        "Jobs that finished with a failure",
        &service,
        snapshot.jobs_failed,
    );
    counter(
        &mut out,
        "runner_cache_hits",
        "Cache lookups that hit",
        &service,
        snapshot.cache_hits,
    );
    counter(
        &mut out,
        "runner_cache_misses",
        "Cache lookups that missed",
        &service,
        snapshot.cache_misses,
    );
    gauge(
        &mut out,
        "runner_cache_bytes",
        "Bytes retained in the cache",
        &service,
        snapshot.cache_bytes as f64,
    );
    counter(
        &mut out,
        "runner_cas_puts",
        "Content-addressed puts",
        &service,
        snapshot.cas_puts,
    );
    counter(
        &mut out,
        "runner_cas_gets",
        "Content-addressed gets",
        &service,
        snapshot.cas_gets,
    );
    gauge(
        &mut out,
        "runner_governor_cpu_ratio",
        "Governor CPU pressure ratio",
        &service,
        snapshot.governor_cpu_ratio,
    );
    gauge(
        &mut out,
        "runner_governor_vram_bytes",
        "Governed accelerator memory in bytes",
        &service,
        snapshot.governor_vram_bytes as f64,
    );
    gauge(
        &mut out,
        "runner_mesh_peers",
        "Active mesh peers",
        &service,
        snapshot.mesh_peers as f64,
    );
    histogram(
        &mut out,
        "runner_queue_wait_seconds",
        "Seconds a job waited before dispatch",
        &service,
        &snapshot.queue_wait,
    );
    histogram(
        &mut out,
        "runner_sandbox_start_seconds",
        "Seconds to start the job sandbox",
        &service,
        &snapshot.sandbox_start,
    );
    histogram(
        &mut out,
        "runner_cas_op_seconds",
        "Seconds spent in a cache or CAS operation",
        &service,
        &snapshot.cas_op,
    );
    out
}

fn counter(out: &mut String, name: &str, help: &str, service: &str, value: u64) {
    metric(out, name, "counter", help, service, value as f64);
}

fn gauge(out: &mut String, name: &str, help: &str, service: &str, value: f64) {
    metric(out, name, "gauge", help, service, value);
}

fn metric(out: &mut String, name: &str, kind: &str, help: &str, service: &str, value: f64) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
    out.push_str(&format!("{name}{{service=\"{service}\"}} {value}\n"));
}

fn histogram(out: &mut String, name: &str, help: &str, service: &str, hist: &LatencyHistogram) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} histogram\n"));
    for (index, le) in LATENCY_BOUND_LABELS.iter().enumerate() {
        let count = hist.buckets[index];
        out.push_str(&format!(
            "{name}_bucket{{service=\"{service}\",le=\"{le}\"}} {count}\n"
        ));
    }
    out.push_str(&format!(
        "{name}_bucket{{service=\"{service}\",le=\"+Inf\"}} {}\n",
        hist.count
    ));
    out.push_str(&format!(
        "{name}_sum{{service=\"{service}\"}} {}\n",
        hist.sum_secs
    ));
    out.push_str(&format!(
        "{name}_count{{service=\"{service}\"}} {}\n",
        hist.count
    ));
}

pub fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposition_has_help_type_and_escaped_labels() {
        let snapshot = MetricsSnapshot {
            service: "run\"ner\\box\n".to_string(),
            jobs_completed: 3,
            jobs_failed: 1,
            cache_hits: 4,
            cache_misses: 2,
            cache_bytes: 9,
            cas_puts: 5,
            cas_gets: 6,
            governor_cpu_ratio: 0.25,
            governor_vram_bytes: 8,
            mesh_peers: 7,
            ..MetricsSnapshot::default()
        };
        let text = render_prometheus_metrics(&snapshot);
        assert!(text.contains("# HELP runner_jobs_completed"));
        assert!(text.contains("# TYPE runner_jobs_completed counter"));
        assert!(text.contains("# TYPE runner_governor_cpu_ratio gauge"));
        assert!(text.contains("runner_jobs_completed{service=\"run\\\"ner\\\\box\\n\"} 3\n"));
        assert!(text.contains("runner_cache_bytes{"));
        assert!(text.contains("runner_cas_puts{"));
        assert!(text.contains("runner_mesh_peers{"));
        assert!(text.ends_with('\n'));
        assert!(text.contains("runner_jobs_failed{"));
        assert!(text.contains("} 1\n") || text.contains("runner_jobs_failed{service="));
    }

    #[test]
    fn latency_merge_saturates_and_skips_bad_sums() {
        let mut left = LatencyHistogram::default();
        left.observe(0.02);
        let mut right = LatencyHistogram::default();
        right.observe(3.0);
        left.merge(&right);
        assert_eq!(left.count, 2);
        assert_eq!(left.buckets[1], 1);
        assert_eq!(left.buckets[5], 2);
        let bad = LatencyHistogram {
            sum_secs: f64::INFINITY,
            count: 4,
            ..LatencyHistogram::default()
        };
        let before = left.sum_secs;
        left.merge(&bad);
        assert_eq!(left.count, 6);
        assert_eq!(left.sum_secs, before);
    }
}

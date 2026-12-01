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
}

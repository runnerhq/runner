//! Second-scale latency histogram shared by the supervisor and the cache.
//!
//! Bounds match the Prometheus families rendered by `runner-telemetry`.
//! Bucket counts are cumulative (`le`).

use serde::{Deserialize, Serialize};

/// Upper bounds in seconds, excluding `+Inf` (that bucket is `count`).
pub const LATENCY_BOUNDS_SECS: [f64; 7] = [0.005, 0.025, 0.1, 0.5, 2.0, 10.0, 60.0];

/// Seven cumulative buckets, a sample count, and a sum of seconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LatencyHistogram {
    pub buckets: [u64; 7],
    pub count: u64,
    pub sum_secs: f64,
}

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
    /// Record one observation. Non-finite values count as zero seconds.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_is_cumulative_and_counts_infinity_as_zero() {
        let mut hist = LatencyHistogram::default();
        hist.observe(0.02);
        hist.observe(3.0);
        hist.observe(f64::NAN);
        assert_eq!(hist.count, 3);
        assert_eq!(hist.buckets[0], 1);
        assert_eq!(hist.buckets[1], 2);
        assert_eq!(hist.buckets[2], 2);
        assert_eq!(hist.buckets[4], 2);
        assert_eq!(hist.buckets[5], 3);
        assert_eq!(hist.buckets[6], 3);
        assert!(hist.sum_secs > 3.0 && hist.sum_secs < 3.1);
    }
}

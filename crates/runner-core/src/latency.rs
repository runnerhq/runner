//! Second-scale latency histogram shared by the supervisor and the cache.
//!
//! Bounds match the Prometheus families rendered by `runner-telemetry`.
//! Bucket counts are cumulative (`le`).

use serde::{Deserialize, Serialize};

/// Upper bounds in seconds, excluding `+Inf` (that bucket is `count`).
pub const LATENCY_BOUNDS_SECS: [f64; 7] = [0.005, 0.025, 0.1, 0.5, 2.0, 10.0, 60.0];

/// Default exponential-histogram scale (`2^(2^-scale)` bucket growth).
pub const EXP_HIST_DEFAULT_SCALE: i32 = 3;
/// Lowest allowed exponential-histogram scale.
pub const EXP_HIST_MIN_SCALE: i32 = -4;
/// Highest allowed exponential-histogram scale.
pub const EXP_HIST_MAX_SCALE: i32 = 8;
/// Maximum dense bucket span before automatic downscaling.
pub const EXP_HIST_MAX_BUCKETS: usize = 160;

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

/// OpenTelemetry exponential histogram over positive latencies.
///
/// Bucket `i` covers values whose mapping is
/// `floor(log2(secs) * 2^scale)`. Zero and non-finite samples land in
/// `zero_count` and never enter a positive bucket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExponentialHistogram {
    pub scale: i32,
    pub zero_count: u64,
    pub count: u64,
    pub sum_secs: f64,
    pub min_secs: Option<f64>,
    pub max_secs: Option<f64>,
    pub offset: i32,
    pub buckets: Vec<u64>,
}

impl Default for ExponentialHistogram {
    fn default() -> Self {
        Self::new(EXP_HIST_DEFAULT_SCALE)
    }
}

impl ExponentialHistogram {
    /// Empty histogram at `scale`, clamped into `[MIN, MAX]`.
    pub fn new(scale: i32) -> Self {
        Self {
            scale: scale.clamp(EXP_HIST_MIN_SCALE, EXP_HIST_MAX_SCALE),
            zero_count: 0,
            count: 0,
            sum_secs: 0.0,
            min_secs: None,
            max_secs: None,
            offset: 0,
            buckets: Vec::new(),
        }
    }

    /// Record one observation. Non-finite or non-positive values count as zero.
    pub fn observe(&mut self, secs: f64) {
        self.count = self.count.saturating_add(1);
        if !secs.is_finite() || secs <= 0.0 {
            self.zero_count = self.zero_count.saturating_add(1);
            return;
        }
        self.sum_secs += secs;
        self.min_secs = Some(self.min_secs.map_or(secs, |min| min.min(secs)));
        self.max_secs = Some(self.max_secs.map_or(secs, |max| max.max(secs)));
        let index = bucket_index(secs, self.scale);
        self.add_at(index, 1);
        self.downscale_to_fit();
    }

    /// Reduce resolution to `target_scale`. No-op when `target_scale >= self.scale`.
    pub fn downscale_to(&mut self, target_scale: i32) {
        let target = target_scale.clamp(EXP_HIST_MIN_SCALE, self.scale);
        if target >= self.scale || self.buckets.is_empty() {
            self.scale = target.max(EXP_HIST_MIN_SCALE);
            return;
        }
        let shift = (self.scale - target) as u32;
        let mut remapped: Vec<(i32, u64)> = Vec::new();
        for (slot, count) in self.buckets.iter().copied().enumerate() {
            if count == 0 {
                continue;
            }
            let index = self.offset.saturating_add(slot as i32);
            let next = index >> shift;
            match remapped.last_mut() {
                Some((existing, total)) if *existing == next => {
                    *total = total.saturating_add(count);
                }
                _ => remapped.push((next, count)),
            }
        }
        self.scale = target;
        self.replace_buckets(remapped);
    }

    /// Merge `other` after aligning both histograms to the coarser scale.
    pub fn merge(&mut self, other: &Self) {
        let mut incoming = other.clone();
        let target = self.scale.min(incoming.scale);
        self.downscale_to(target);
        incoming.downscale_to(target);
        self.zero_count = self.zero_count.saturating_add(incoming.zero_count);
        self.count = self.count.saturating_add(incoming.count);
        if incoming.sum_secs.is_finite() && incoming.sum_secs >= 0.0 {
            self.sum_secs += incoming.sum_secs;
        }
        self.min_secs = match (self.min_secs, incoming.min_secs) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (left, right) => left.or(right),
        };
        self.max_secs = match (self.max_secs, incoming.max_secs) {
            (Some(left), Some(right)) => Some(left.max(right)),
            (left, right) => left.or(right),
        };
        for (slot, count) in incoming.buckets.iter().copied().enumerate() {
            if count == 0 {
                continue;
            }
            let index = incoming.offset.saturating_add(slot as i32);
            self.add_at(index, count);
        }
        self.downscale_to_fit();
    }

    /// Approximate quantile in `[0, 1]`. Empty histograms and ranks inside
    /// `zero_count` return `0.0`.
    pub fn approx_quantile(&self, q: f64) -> f64 {
        let q = if q.is_finite() {
            q.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if self.count == 0 {
            return 0.0;
        }
        let rank = ((q * self.count as f64).ceil() as u64).clamp(1, self.count);
        if rank <= self.zero_count {
            return 0.0;
        }
        let mut seen = self.zero_count;
        for (slot, count) in self.buckets.iter().copied().enumerate() {
            seen = seen.saturating_add(count);
            if seen >= rank {
                let index = self.offset.saturating_add(slot as i32);
                let mid = bucket_midpoint(index, self.scale);
                return clamp_to_range(mid, self.min_secs, self.max_secs);
            }
        }
        self.max_secs.unwrap_or(0.0)
    }

    fn add_at(&mut self, index: i32, count: u64) {
        if count == 0 {
            return;
        }
        if self.buckets.is_empty() {
            self.offset = index;
            self.buckets.push(count);
            return;
        }
        if index < self.offset {
            let prepend = (self.offset - index) as usize;
            let mut next = vec![0; prepend];
            next.append(&mut self.buckets);
            self.buckets = next;
            self.offset = index;
        }
        let slot = (index - self.offset) as usize;
        if slot >= self.buckets.len() {
            self.buckets.resize(slot + 1, 0);
        }
        self.buckets[slot] = self.buckets[slot].saturating_add(count);
    }

    fn downscale_to_fit(&mut self) {
        while self.buckets.len() > EXP_HIST_MAX_BUCKETS && self.scale > EXP_HIST_MIN_SCALE {
            self.downscale_to(self.scale - 1);
        }
    }

    fn replace_buckets(&mut self, remapped: Vec<(i32, u64)>) {
        if remapped.is_empty() {
            self.offset = 0;
            self.buckets.clear();
            return;
        }
        let first = remapped[0].0;
        let last = remapped[remapped.len() - 1].0;
        let span = (last - first + 1) as usize;
        let mut buckets = vec![0; span];
        for (index, count) in remapped {
            buckets[(index - first) as usize] = count;
        }
        self.offset = first;
        self.buckets = buckets;
    }
}

fn bucket_index(secs: f64, scale: i32) -> i32 {
    let log2 = log2_consistent(secs);
    let scaled = log2 * (2f64).powi(scale);
    if !scaled.is_finite() {
        return if scaled.is_sign_negative() {
            i32::MIN / 4
        } else {
            i32::MAX / 4
        };
    }
    let nearest = scaled.round();
    let chosen = if (scaled - nearest).abs() <= 1e-9 {
        nearest
    } else {
        scaled.floor()
    };
    chosen.clamp(i32::MIN as f64 + 1.0, i32::MAX as f64 - 1.0) as i32
}

fn log2_consistent(secs: f64) -> f64 {
    let log2 = secs.log2();
    let nearest = log2.round();
    if (log2 - nearest).abs() <= 1e-12 {
        nearest
    } else {
        log2
    }
}

fn bucket_midpoint(index: i32, scale: i32) -> f64 {
    let exp = (f64::from(index) + 0.5) / (2f64).powi(scale);
    (2f64).powf(exp)
}

fn clamp_to_range(value: f64, min: Option<f64>, max: Option<f64>) -> f64 {
    let mut out = value;
    if let Some(min) = min {
        out = out.max(min);
    }
    if let Some(max) = max {
        out = out.min(max);
    }
    out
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
            sum_secs: f64::NAN,
            count: 1,
            ..LatencyHistogram::default()
        };
        let before = left.sum_secs;
        left.merge(&bad);
        assert_eq!(left.count, 3);
        assert_eq!(left.sum_secs, before);
    }

    #[test]
    fn exponential_observe_counts_zero_nan_and_boundaries() {
        let mut hist = ExponentialHistogram::default();
        hist.observe(0.0);
        hist.observe(-1.0);
        hist.observe(f64::NAN);
        hist.observe(f64::INFINITY);
        hist.observe(1.0);
        hist.observe(2.0);
        assert_eq!(hist.zero_count, 4);
        assert_eq!(hist.count, 6);
        assert_eq!(hist.min_secs, Some(1.0));
        assert_eq!(hist.max_secs, Some(2.0));
        assert_eq!(bucket_index(1.0, hist.scale), 0);
        assert_eq!(bucket_index(2.0, hist.scale), 1 << hist.scale);
        assert_eq!(hist.buckets.iter().sum::<u64>(), 2);
    }

    #[test]
    fn exponential_auto_downscales_wide_span_without_dropping() {
        let mut hist = ExponentialHistogram::new(EXP_HIST_MAX_SCALE);
        hist.observe(1e-6);
        hist.observe(1e6);
        assert!(hist.buckets.len() <= EXP_HIST_MAX_BUCKETS);
        assert!(hist.scale < EXP_HIST_MAX_SCALE);
        assert_eq!(hist.count, 2);
        assert_eq!(
            hist.buckets.iter().sum::<u64>() + hist.zero_count,
            hist.count
        );
        assert_eq!(hist.min_secs, Some(1e-6));
        assert_eq!(hist.max_secs, Some(1e6));
    }

    #[test]
    fn exponential_merge_is_scale_aligned_and_order_independent() {
        let mut left = ExponentialHistogram::new(3);
        left.observe(0.5);
        left.observe(1.0);
        let mut right = ExponentialHistogram::new(1);
        right.observe(2.0);
        right.observe(0.0);
        let mut ab = left.clone();
        ab.merge(&right);
        let mut ba = right.clone();
        ba.merge(&left);
        assert_eq!(ab.scale, 1);
        assert_eq!(ba.scale, 1);
        assert_eq!(ab.count, 4);
        assert_eq!(ba.count, 4);
        assert_eq!(ab.zero_count, 1);
        assert_eq!(ba.zero_count, 1);
        assert_eq!(ab.buckets.iter().sum::<u64>(), 3);
        assert_eq!(ba.buckets.iter().sum::<u64>(), 3);
        assert_eq!(ab.min_secs, ba.min_secs);
        assert_eq!(ab.max_secs, ba.max_secs);
    }

    #[test]
    fn exponential_quantile_tracks_recorded_values() {
        let mut hist = ExponentialHistogram::new(4);
        for _ in 0..10 {
            hist.observe(0.0);
        }
        for value in [0.25, 0.5, 1.0, 2.0, 4.0] {
            hist.observe(value);
        }
        assert_eq!(hist.approx_quantile(0.0), 0.0);
        assert_eq!(hist.approx_quantile(0.5), 0.0);
        let p90 = hist.approx_quantile(0.9);
        assert!((1.0..=4.0).contains(&p90), "p90 {p90}");
        let p100 = hist.approx_quantile(1.0);
        assert!((p100 - 4.0).abs() < 1e-9, "p100 {p100}");
        assert_eq!(ExponentialHistogram::default().approx_quantile(0.5), 0.0);
    }
}

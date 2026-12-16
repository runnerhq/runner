//! 5-minute idle scale-to-zero supervisor.
//!
//! Neither DigitalOcean nor Render natively self-terminates a paid
//! instance after 5 idle minutes, so the supervisor tracks idleness and
//! calls the provider delete API itself.

use std::time::{Duration, Instant};

/// Idle duration before self-termination (credit preservation).
pub const IDLE_TERMINATE_SECS: u64 = 300;

/// Tracks node idleness against the terminate threshold.
#[derive(Debug, Clone)]
pub struct IdleTracker {
    last_active: Instant,
    jobs_active: u32,
    idle_terminate_secs: u64,
}

impl IdleTracker {
    pub fn new(now: Instant) -> Self {
        Self {
            last_active: now,
            jobs_active: 0,
            idle_terminate_secs: IDLE_TERMINATE_SECS,
        }
    }

    /// Tracker with an explicit idle threshold (seconds) instead
    /// of [`IDLE_TERMINATE_SECS`].
    pub fn with_idle_shutdown_secs(now: Instant, idle_shutdown_secs: u64) -> Self {
        Self {
            last_active: now,
            jobs_active: 0,
            idle_terminate_secs: idle_shutdown_secs,
        }
    }

    /// Idle threshold in seconds.
    pub fn idle_terminate_secs(&self) -> u64 {
        self.idle_terminate_secs
    }

    /// Override the idle threshold (seconds) in place.
    pub fn set_idle_shutdown_secs(&mut self, idle_shutdown_secs: u64) {
        self.idle_terminate_secs = idle_shutdown_secs;
    }

    pub fn mark_active(&mut self, now: Instant) {
        self.last_active = now;
    }

    pub fn set_jobs_active(&mut self, jobs: u32, now: Instant) {
        self.jobs_active = jobs;
        if jobs > 0 {
            self.last_active = now;
        }
    }

    pub fn idle_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_active)
    }

    /// Terminate only when idle past the threshold with zero
    /// jobs (5 consecutive minutes by default).
    pub fn should_terminate(&self, now: Instant) -> bool {
        self.jobs_active == 0 && self.idle_for(now) >= Duration::from_secs(self.idle_terminate_secs)
    }
}

/// Link-local preemption notice state (pure): interrupt notices
/// arrive over the metadata endpoint; the caller polls and feeds
/// arrivals here. No I/O, no clock reads — fully deterministic
/// under test.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreemptionState {
    noticed_at: Option<Instant>,
}

impl PreemptionState {
    pub fn new() -> Self {
        Self { noticed_at: None }
    }

    /// Record a preemption notice arrival. First notice wins:
    /// repeats never extend the drain grace.
    pub fn on_preemption_notice(&mut self, now: Instant) {
        if self.noticed_at.is_none() {
            self.noticed_at = Some(now);
        }
    }

    pub fn notice_received(&self) -> bool {
        self.noticed_at.is_some()
    }

    /// Decide this poll: no notice stays serving; a notice inside
    /// the drain grace cordons and drains; an elapsed grace
    /// terminates to preserve credits.
    pub fn decide(&self, now: Instant, drain_grace: Duration) -> DrainDecision {
        match self.noticed_at {
            None => DrainDecision::Keep,
            Some(at) if now.saturating_duration_since(at) < drain_grace => {
                DrainDecision::CordonAndDrain
            }
            Some(_) => DrainDecision::Terminate,
        }
    }
}

/// Watchdog decision for a preemptible node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrainDecision {
    /// No notice: keep serving.
    Keep,
    /// Notice arrived, grace unelapsed: stop taking work, drain.
    CordonAndDrain,
    /// Grace elapsed: terminate.
    Terminate,
}

/// Watchdog decision for one poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScaleAction {
    /// Keep running (queue non-empty or grace period unelapsed).
    Keep,
    /// Idle 5 minutes with an empty queue: terminate to preserve credits.
    Terminate { instance_id: String },
}

/// Provider teardown behind the watchdog (mockable for tests).
pub trait Terminator {
    fn terminate(&mut self, instance_id: &str) -> Result<(), String>;
}

/// 5-minute idle watchdog over one cloud instance.
pub struct AutoscaleController<T: Terminator> {
    tracker: IdleTracker,
    instance_id: String,
    terminator: T,
}

impl<T: Terminator> AutoscaleController<T> {
    pub fn new(instance_id: impl Into<String>, now: Instant, terminator: T) -> Self {
        Self {
            tracker: IdleTracker::new(now),
            instance_id: instance_id.into(),
            terminator,
        }
    }

    /// Override the idle threshold (seconds) on this controller.
    pub fn with_idle_shutdown_secs(mut self, idle_shutdown_secs: u64) -> Self {
        self.tracker.set_idle_shutdown_secs(idle_shutdown_secs);
        self
    }

    /// Reset the idle clock (webhook wakeup: activity is imminent even
    /// though the queue has not been re-polled yet).
    pub fn mark_active(&mut self, now: Instant) {
        self.tracker.mark_active(now);
    }

    /// Poll once: any queued depth resets the idle clock; an empty queue
    /// for 5 consecutive minutes triggers provider termination.
    pub fn poll(&mut self, now: Instant, queue_depth: u32) -> Result<ScaleAction, String> {
        if queue_depth > 0 {
            self.tracker.set_jobs_active(1, now);
            return Ok(ScaleAction::Keep);
        }
        self.tracker.set_jobs_active(0, now);
        if self.tracker.should_terminate(now) {
            self.terminator.terminate(&self.instance_id)?;
            return Ok(ScaleAction::Terminate {
                instance_id: self.instance_id.clone(),
            });
        }
        Ok(ScaleAction::Keep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockTerminator {
        terminated: Vec<String>,
    }

    impl Terminator for MockTerminator {
        fn terminate(&mut self, instance_id: &str) -> Result<(), String> {
            self.terminated.push(instance_id.to_string());
            Ok(())
        }
    }

    #[test]
    fn watchdog_terminates_after_five_idle_minutes() {
        let start = Instant::now();
        let mut controller =
            AutoscaleController::new("i-1", start, MockTerminator { terminated: vec![] });
        assert_eq!(
            controller
                .poll(start + Duration::from_secs(299), 0)
                .unwrap(),
            ScaleAction::Keep
        );
        assert_eq!(
            controller
                .poll(start + Duration::from_secs(300), 0)
                .unwrap(),
            ScaleAction::Terminate {
                instance_id: "i-1".to_string()
            }
        );
        assert_eq!(controller.terminator.terminated, vec!["i-1".to_string()]);
    }

    #[test]
    fn queued_work_resets_watchdog() {
        let start = Instant::now();
        let mut controller =
            AutoscaleController::new("i-1", start, MockTerminator { terminated: vec![] });
        assert_eq!(
            controller
                .poll(start + Duration::from_secs(299), 3)
                .unwrap(),
            ScaleAction::Keep
        );
        assert_eq!(
            controller
                .poll(start + Duration::from_secs(598), 0)
                .unwrap(),
            ScaleAction::Keep
        );
    }

    #[test]
    fn terminates_after_five_idle_minutes() {
        let start = Instant::now();
        let tracker = IdleTracker::new(start);
        assert!(!tracker.should_terminate(start + Duration::from_secs(299)));
        assert!(tracker.should_terminate(start + Duration::from_secs(300)));
    }

    #[test]
    fn active_jobs_block_termination() {
        let start = Instant::now();
        let mut tracker = IdleTracker::new(start);
        tracker.set_jobs_active(1, start + Duration::from_secs(1000));
        assert!(!tracker.should_terminate(start + Duration::from_secs(10_000)));
    }

    #[test]
    fn activity_resets_idle_clock() {
        let start = Instant::now();
        let mut tracker = IdleTracker::new(start);
        tracker.mark_active(start + Duration::from_secs(299));
        assert!(!tracker.should_terminate(start + Duration::from_secs(300)));
        assert!(tracker.should_terminate(start + Duration::from_secs(599)));
    }

    #[test]
    fn custom_idle_threshold_overrides_five_minutes() {
        let start = Instant::now();
        let tracker = IdleTracker::with_idle_shutdown_secs(start, 60);
        assert_eq!(tracker.idle_terminate_secs(), 60);
        assert!(!tracker.should_terminate(start + Duration::from_secs(59)));
        assert!(tracker.should_terminate(start + Duration::from_secs(60)));
        // The default constructor still carries the 5-minute floor.
        assert_eq!(IdleTracker::new(start).idle_terminate_secs(), 300);
        assert_eq!(IDLE_TERMINATE_SECS, 300);
    }

    #[test]
    fn controller_honors_a_custom_idle_threshold() {
        let start = Instant::now();
        let mut controller =
            AutoscaleController::new("i-9", start, MockTerminator { terminated: vec![] })
                .with_idle_shutdown_secs(60);
        assert_eq!(
            controller.poll(start + Duration::from_secs(59), 0).unwrap(),
            ScaleAction::Keep
        );
        assert_eq!(
            controller.poll(start + Duration::from_secs(60), 0).unwrap(),
            ScaleAction::Terminate {
                instance_id: "i-9".to_string()
            }
        );
        assert_eq!(controller.terminator.terminated, vec!["i-9".to_string()]);
    }

    #[test]
    fn preemption_notice_cordons_then_terminates_after_grace() {
        let start = Instant::now();
        let grace = Duration::from_secs(30);
        let mut state = PreemptionState::new();
        assert!(!state.notice_received());
        assert_eq!(state.decide(start, grace), DrainDecision::Keep);
        state.on_preemption_notice(start);
        assert!(state.notice_received());
        assert_eq!(
            state.decide(start + Duration::from_secs(1), grace),
            DrainDecision::CordonAndDrain
        );
        assert_eq!(
            state.decide(start + Duration::from_secs(29), grace),
            DrainDecision::CordonAndDrain
        );
        // A repeat notice never extends the grace window.
        state.on_preemption_notice(start + Duration::from_secs(20));
        assert_eq!(
            state.decide(start + Duration::from_secs(30), grace),
            DrainDecision::Terminate
        );
        assert_eq!(
            state.decide(start + Duration::from_secs(300), grace),
            DrainDecision::Terminate
        );
    }
}

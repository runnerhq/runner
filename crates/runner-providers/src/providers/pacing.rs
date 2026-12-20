//! Shared forge pacer: per-org Retry-After floors and
//! Completion > Claim > Trace > Poll lane arbitration.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use crate::github::client::parse_retry_after_secs;

/// Bounded retry budget for transient completion updates.
pub const COMPLETION_MAX_ATTEMPTS: usize = 3;

const DEFAULT_MAX_IN_FLIGHT: usize = 8;
const DEFAULT_429_FLOOR: Duration = Duration::from_secs(5);
const DEFAULT_MAX_FLOOR: Duration = Duration::from_secs(3600);

/// Priority lane for one forge HTTP call. Lower discriminant wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ForgeLane {
    Completion = 0,
    Claim = 1,
    Trace = 2,
    Poll = 3,
}

impl ForgeLane {
    fn index(self) -> usize {
        self as usize
    }
}

fn normalize_org(org: &str) -> String {
    org.trim().to_ascii_lowercase()
}

fn header_trim<'a>(headers: &'a reqwest::header::HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn remaining_is_zero(headers: &reqwest::header::HeaderMap) -> bool {
    header_trim(headers, "x-ratelimit-remaining") == Some("0")
}

fn reset_delta(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let reset = header_trim(headers, "x-ratelimit-reset")?
        .parse::<u64>()
        .ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(Duration::from_secs(reset.saturating_sub(now)))
}

/// Classify a rate-limit delay from status and headers.
///
/// Reuses [`parse_retry_after_secs`]: HTTP-dates stay `None`.
pub fn classify_rate_limit_delay(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    default_429_floor: Duration,
    max_floor: Duration,
) -> Option<Duration> {
    let retry = parse_retry_after_secs(headers).map(Duration::from_secs);
    let delay = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        retry
            .or_else(|| {
                if remaining_is_zero(headers) {
                    reset_delta(headers)
                } else {
                    None
                }
            })
            .unwrap_or(default_429_floor)
    } else if status == reqwest::StatusCode::FORBIDDEN {
        if retry.is_some() || remaining_is_zero(headers) {
            retry
                .or_else(|| reset_delta(headers))
                .unwrap_or(default_429_floor)
        } else {
            return None;
        }
    } else if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        retry?
    } else {
        return None;
    };
    Some(delay.min(max_floor))
}

struct Waiter {
    id: u64,
    org: String,
}

struct PacerState {
    floors: HashMap<String, Instant>,
    in_flight: usize,
    queues: [VecDeque<Waiter>; 4],
    granted: HashMap<u64, ()>,
    next_id: u64,
    rr_last: [Option<String>; 4],
}

impl PacerState {
    fn new() -> Self {
        Self {
            floors: HashMap::new(),
            in_flight: 0,
            queues: Default::default(),
            granted: HashMap::new(),
            next_id: 1,
            rr_last: Default::default(),
        }
    }

    fn remaining_floor(&self, org: &str) -> Duration {
        match self.floors.get(org) {
            Some(until) => until.saturating_duration_since(Instant::now()),
            None => Duration::ZERO,
        }
    }

    fn org_blocked(&self, org: &str) -> bool {
        self.remaining_floor(org) > Duration::ZERO
    }
}

/// Shared in-flight and Retry-After arbiter for forge HTTP calls.
pub struct ForgePacer {
    state: Mutex<PacerState>,
    notify: Notify,
    max_in_flight: usize,
    default_429_floor: Duration,
    max_floor: Duration,
}

impl std::fmt::Debug for ForgePacer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForgePacer")
            .field("max_in_flight", &self.max_in_flight)
            .field("default_429_floor", &self.default_429_floor)
            .field("max_floor", &self.max_floor)
            .finish_non_exhaustive()
    }
}

impl Default for ForgePacer {
    fn default() -> Self {
        Self::new()
    }
}

impl ForgePacer {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(PacerState::new()),
            notify: Notify::new(),
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            default_429_floor: DEFAULT_429_FLOOR,
            max_floor: DEFAULT_MAX_FLOOR,
        }
    }

    pub fn with_max_in_flight(mut self, max: usize) -> Self {
        self.max_in_flight = max.max(1);
        self
    }

    pub fn with_default_429_floor(mut self, floor: Duration) -> Self {
        self.default_429_floor = floor;
        self
    }

    pub fn with_max_floor(mut self, floor: Duration) -> Self {
        self.max_floor = floor;
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PacerState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Raise the org floor from a response. Never blocks.
    pub fn record_response(
        &self,
        org: &str,
        status: reqwest::StatusCode,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<Duration> {
        let delay =
            classify_rate_limit_delay(status, headers, self.default_429_floor, self.max_floor)?;
        let org = normalize_org(org);
        let until = Instant::now() + delay;
        let mut state = self.lock();
        let entry = state.floors.entry(org).or_insert(until);
        if until > *entry {
            *entry = until;
        }
        drop(state);
        self.notify.notify_waiters();
        Some(delay)
    }

    pub fn remaining_floor(&self, org: &str) -> Duration {
        self.lock().remaining_floor(&normalize_org(org))
    }

    /// Sleep until the org floor expires, rechecking after each wakeup.
    pub async fn wait_floor(&self, org: &str) {
        let org = normalize_org(org);
        loop {
            let notified = self.notify.notified();
            let remaining = self.lock().remaining_floor(&org);
            if remaining.is_zero() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(remaining) => {}
                _ = notified => {}
            }
        }
    }

    /// Wait the org floor, then take an in-flight slot for `lane`.
    pub async fn acquire(self: &Arc<Self>, org: &str, lane: ForgeLane) -> PacerPermit {
        let org = normalize_org(org);
        self.wait_floor(&org).await;
        let id = {
            let mut state = self.lock();
            let id = state.next_id;
            state.next_id = state.next_id.saturating_add(1);
            state.queues[lane.index()].push_back(Waiter {
                id,
                org: org.clone(),
            });
            id
        };
        let mut ticket = WaitTicket {
            pacer: Arc::clone(self),
            id,
            lane,
            granted: false,
        };
        loop {
            let notified = self.notify.notified();
            let (granted_any, id_granted, remaining) = self.poll_or_try_grant(id, &org);
            if granted_any {
                self.notify.notify_waiters();
            }
            if id_granted {
                ticket.granted = true;
                return PacerPermit {
                    pacer: Arc::clone(self),
                    id,
                };
            }
            if remaining > Duration::ZERO {
                tokio::select! {
                    _ = tokio::time::sleep(remaining) => {}
                    _ = notified => {}
                }
            } else {
                notified.await;
            }
        }
    }

    fn poll_or_try_grant(&self, id: u64, org: &str) -> (bool, bool, Duration) {
        let mut state = self.lock();
        let granted_any = self.try_grant_locked(&mut state);
        let id_granted = state.granted.contains_key(&id);
        let remaining = if id_granted {
            Duration::ZERO
        } else {
            state.remaining_floor(org)
        };
        (granted_any, id_granted, remaining)
    }

    fn try_grant_locked(&self, state: &mut PacerState) -> bool {
        let mut granted_any = false;
        while state.in_flight < self.max_in_flight {
            let Some((lane, index)) = next_grant(state) else {
                break;
            };
            let waiter = state.queues[lane]
                .remove(index)
                .expect("grant index stays in range");
            state.rr_last[lane] = Some(waiter.org);
            state.granted.insert(waiter.id, ());
            state.in_flight += 1;
            granted_any = true;
        }
        granted_any
    }

    fn try_grant(&self) {
        let granted_any = {
            let mut state = self.lock();
            self.try_grant_locked(&mut state)
        };
        if granted_any {
            self.notify.notify_waiters();
        }
    }

    fn cancel_waiter(&self, id: u64, lane: ForgeLane) {
        let mut state = self.lock();
        if state.granted.remove(&id).is_some() {
            state.in_flight = state.in_flight.saturating_sub(1);
        } else if let Some(index) = state.queues[lane.index()]
            .iter()
            .position(|waiter| waiter.id == id)
        {
            state.queues[lane.index()].remove(index);
        }
        drop(state);
        self.try_grant();
    }
}

fn next_grant(state: &PacerState) -> Option<(usize, usize)> {
    for lane in 0..4 {
        if let Some(index) = pick_round_robin(state, lane) {
            return Some((lane, index));
        }
    }
    None
}

fn pick_round_robin(state: &PacerState, lane: usize) -> Option<usize> {
    let queue = &state.queues[lane];
    if queue.is_empty() {
        return None;
    }
    let mut orgs = Vec::new();
    for waiter in queue {
        if !state.org_blocked(&waiter.org) && !orgs.iter().any(|org| org == &waiter.org) {
            orgs.push(waiter.org.clone());
        }
    }
    if orgs.is_empty() {
        return None;
    }
    let start = state.rr_last[lane]
        .as_ref()
        .and_then(|last| orgs.iter().position(|org| org == last))
        .map(|index| (index + 1) % orgs.len())
        .unwrap_or(0);
    let chosen = &orgs[start];
    queue.iter().position(|waiter| &waiter.org == chosen)
}

struct WaitTicket {
    pacer: Arc<ForgePacer>,
    id: u64,
    lane: ForgeLane,
    granted: bool,
}

impl Drop for WaitTicket {
    fn drop(&mut self) {
        if !self.granted {
            self.pacer.cancel_waiter(self.id, self.lane);
        }
    }
}

/// In-flight slot. Dropping it releases the slot and wakes waiters.
pub struct PacerPermit {
    pacer: Arc<ForgePacer>,
    id: u64,
}

impl Drop for PacerPermit {
    fn drop(&mut self) {
        {
            let mut state = self.pacer.lock();
            state.granted.remove(&self.id);
            state.in_flight = state.in_flight.saturating_sub(1);
            let _ = self.pacer.try_grant_locked(&mut state);
        }
        self.pacer.notify.notify_waiters();
    }
}

/// Record a rate-limit floor when the status is 403, 429, or 503.
pub fn record_if_limited(
    pacer: &ForgePacer,
    org: &str,
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
) {
    if status == reqwest::StatusCode::FORBIDDEN
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::SERVICE_UNAVAILABLE
    {
        let _ = pacer.record_response(org, status, headers);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};
    use reqwest::StatusCode;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(
                reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn classify_rate_limit_delay_covers_status_edges() {
        let max = Duration::from_secs(3600);
        let floor = Duration::from_secs(5);
        assert_eq!(
            classify_rate_limit_delay(StatusCode::FORBIDDEN, &HeaderMap::new(), floor, max),
            None
        );
        let retry = headers(&[("Retry-After", "9")]);
        assert_eq!(
            classify_rate_limit_delay(StatusCode::FORBIDDEN, &retry, floor, max),
            Some(Duration::from_secs(9))
        );
        let remaining = headers(&[("x-ratelimit-remaining", "0")]);
        assert_eq!(
            classify_rate_limit_delay(StatusCode::FORBIDDEN, &remaining, floor, max),
            Some(floor)
        );
        assert_eq!(
            classify_rate_limit_delay(StatusCode::TOO_MANY_REQUESTS, &HeaderMap::new(), floor, max),
            Some(floor)
        );
        assert_eq!(
            classify_rate_limit_delay(StatusCode::TOO_MANY_REQUESTS, &retry, floor, max),
            Some(Duration::from_secs(9))
        );
        assert_eq!(
            classify_rate_limit_delay(
                StatusCode::SERVICE_UNAVAILABLE,
                &HeaderMap::new(),
                floor,
                max
            ),
            None
        );
        assert_eq!(
            classify_rate_limit_delay(StatusCode::SERVICE_UNAVAILABLE, &retry, floor, max),
            Some(Duration::from_secs(9))
        );
        let mut dated = HeaderMap::new();
        dated.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert_eq!(
            classify_rate_limit_delay(StatusCode::TOO_MANY_REQUESTS, &dated, floor, max),
            Some(floor)
        );
        let huge = headers(&[("Retry-After", "99999")]);
        assert_eq!(
            classify_rate_limit_delay(StatusCode::TOO_MANY_REQUESTS, &huge, floor, max),
            Some(max)
        );
    }

    #[tokio::test]
    async fn lanes_grant_completion_before_poll() {
        let pacer = Arc::new(ForgePacer::new().with_max_in_flight(1));
        let held = pacer.acquire("org", ForgeLane::Poll).await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let poll_order = order.clone();
        let claim_order = order.clone();
        let completion_order = order.clone();
        let poll_pacer = pacer.clone();
        let claim_pacer = pacer.clone();
        let completion_pacer = pacer.clone();
        let poll = tokio::spawn(async move {
            let _permit = poll_pacer.acquire("org", ForgeLane::Poll).await;
            poll_order.lock().unwrap().push(ForgeLane::Poll);
        });
        tokio::task::yield_now().await;
        let claim = tokio::spawn(async move {
            let _permit = claim_pacer.acquire("org", ForgeLane::Claim).await;
            claim_order.lock().unwrap().push(ForgeLane::Claim);
        });
        tokio::task::yield_now().await;
        let completion = tokio::spawn(async move {
            let _permit = completion_pacer.acquire("org", ForgeLane::Completion).await;
            completion_order.lock().unwrap().push(ForgeLane::Completion);
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(held);
        completion.await.unwrap();
        claim.await.unwrap();
        poll.await.unwrap();
        assert_eq!(
            order.lock().unwrap().as_slice(),
            &[ForgeLane::Completion, ForgeLane::Claim, ForgeLane::Poll]
        );
    }

    #[tokio::test]
    async fn same_lane_round_robins_across_orgs() {
        let pacer = Arc::new(ForgePacer::new().with_max_in_flight(1));
        let held = pacer.acquire("org-a", ForgeLane::Poll).await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut joins = Vec::new();
        for org in ["org-a", "org-a", "org-b", "org-b"] {
            let pacer = pacer.clone();
            let order = order.clone();
            joins.push(tokio::spawn(async move {
                let _permit = pacer.acquire(org, ForgeLane::Poll).await;
                order.lock().unwrap().push(org.to_string());
            }));
            tokio::task::yield_now().await;
        }
        drop(held);
        for join in joins {
            join.await.unwrap();
        }
        let seen = order.lock().unwrap().clone();
        assert_eq!(seen.len(), 4);
        assert_ne!(seen[0], seen[1], "{seen:?}");
    }

    #[tokio::test]
    async fn retry_after_on_one_org_does_not_block_another() {
        let pacer = Arc::new(
            ForgePacer::new()
                .with_default_429_floor(Duration::from_millis(200))
                .with_max_floor(Duration::from_secs(2)),
        );
        let limited = headers(&[("Retry-After", "1")]);
        pacer.record_response("org-a", StatusCode::TOO_MANY_REQUESTS, &limited);
        assert!(pacer.remaining_floor("org-a") > Duration::ZERO);
        assert_eq!(pacer.remaining_floor("org-b"), Duration::ZERO);
        let start = Instant::now();
        let _permit = pacer.acquire("org-b", ForgeLane::Poll).await;
        assert!(start.elapsed() < Duration::from_millis(200));
    }

    #[tokio::test]
    async fn queued_waiter_wakes_when_floor_expires_with_no_other_tasks() {
        let pacer = Arc::new(
            ForgePacer::new()
                .with_max_in_flight(1)
                .with_default_429_floor(Duration::from_millis(80)),
        );
        let held = pacer.acquire("org-a", ForgeLane::Poll).await;
        let waiter_pacer = pacer.clone();
        let waiter =
            tokio::spawn(async move { waiter_pacer.acquire("org-a", ForgeLane::Poll).await });
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        let start = Instant::now();
        pacer.record_response("org-a", StatusCode::TOO_MANY_REQUESTS, &HeaderMap::new());
        drop(held);
        let permit = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("queued waiter hung after the floor expired")
            .unwrap();
        drop(permit);
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(60),
            "waiter returned before the floor elapsed: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "waiter exceeded the short timeout: {elapsed:?}"
        );
    }
}

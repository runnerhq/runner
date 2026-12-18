//! Cross-platform power and lid interception: pre-sleep handover
//! events so the daemon can checkpoint before the host suspends.
//!
//! Each platform module owns its OS mechanism (logind inhibit on
//! Linux, IOKit callbacks on macOS, a message pump on Windows) and
//! publishes onto one broadcast channel. Platforms without support
//! (containers, headless VMs, unknown OSes) disable cleanly: [`start`]
//! returns `None` and boot proceeds normally.

pub mod linux;
pub mod macos;
pub mod windows;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

/// Unified power transition observed on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerEvent {
    /// Sleep is imminent; `delay_ms` is the grace window the watcher
    /// holds the transition for consumer handover (platform-specific,
    /// documented per backend; 0 means notify-only).
    PreparingSleep { delay_ms: u64 },
    /// The host resumed from sleep.
    Resumed,
    /// Laptop lid closed.
    LidClosed,
    /// Laptop lid opened.
    LidOpened,
}

/// Live power watcher: subscribe for transitions. The platform
/// backend runs until process exit; dropping the watcher does not
/// stop it (daemons never unsubscribe).
pub struct PowerWatcher {
    tx: tokio::sync::broadcast::Sender<PowerEvent>,
}

impl PowerWatcher {
    /// Observe power transitions (lagging receivers skip to live).
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<PowerEvent> {
        self.tx.subscribe()
    }
}

/// RAII sleep veto, held while AC-powered jobs run. Exactly one
/// platform backend is re-exported; unknown platforms get a stub
/// that always declines.
#[cfg(target_os = "linux")]
pub use linux::WakeLockGuard;
#[cfg(target_os = "macos")]
pub use macos::WakeLockGuard;
#[cfg(windows)]
pub use windows::WakeLockGuard;

/// Fallback for platforms without a wake backend: acquisition always
/// declines (callers treat `None` as "stay unguarded").
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub struct WakeLockGuard {
    _private: (),
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl WakeLockGuard {
    pub fn acquire() -> Option<Self> {
        None
    }
}

/// Start the platform backend. Returns `None` (with a loud note)
/// when power management is unavailable — containers, headless VMs,
/// or unknown platforms — so daemon boot never blocks on it. Must be
/// called from async context (the Linux backend spawns tasks).
pub fn start() -> Option<PowerWatcher> {
    let (tx, _) = tokio::sync::broadcast::channel(16);
    #[cfg(target_os = "linux")]
    let ok = linux::spawn(tx.clone());
    #[cfg(target_os = "macos")]
    let ok = macos::spawn(tx.clone());
    #[cfg(windows)]
    let ok = windows::spawn(tx.clone());
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let ok = {
        let _ = tx;
        eprintln!("[runner] power watcher disabled: unsupported platform");
        false
    };
    if ok {
        Some(PowerWatcher { tx })
    } else {
        None
    }
}

struct HandoverGate {
    generation: AtomicU64,
    mu: Mutex<()>,
    cv: Condvar,
}

fn handover_gate() -> &'static HandoverGate {
    static GATE: OnceLock<HandoverGate> = OnceLock::new();
    GATE.get_or_init(|| HandoverGate {
        generation: AtomicU64::new(0),
        mu: Mutex::new(()),
        cv: Condvar::new(),
    })
}

fn handover_notify() -> &'static Notify {
    static NOTIFY: OnceLock<Notify> = OnceLock::new();
    NOTIFY.get_or_init(Notify::new)
}

/// Monotonic count of completed handovers. A waiter snapshots this
/// before publishing `PreparingSleep` so a signal from a previous
/// cycle cannot satisfy the new wait.
pub fn handover_generation() -> u64 {
    handover_gate().generation.load(Ordering::Acquire)
}

/// Wake every handover waiter. Safe to call with nobody waiting:
/// the generation still advances and both the condvar and the
/// `Notify` treat an empty waiter set as a no-op.
pub fn signal_handover_done() {
    let gate = handover_gate();
    gate.generation.fetch_add(1, Ordering::Release);
    gate.cv.notify_all();
    handover_notify().notify_waiters();
}

/// Block until [`signal_handover_done`] advances past `snapshot`, or
/// until `timeout` elapses. Returns whether a signal was observed.
/// Used from the macOS power callback, which is not a tokio task.
pub fn wait_handover(snapshot: u64, timeout: Duration) -> bool {
    let gate = handover_gate();
    if gate.generation.load(Ordering::Acquire) != snapshot {
        return true;
    }
    let guard = match gate.mu.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let wait = gate.cv.wait_timeout_while(guard, timeout, |_| {
        gate.generation.load(Ordering::Acquire) == snapshot
    });
    match wait {
        Ok((_, status)) => !status.timed_out(),
        Err(poisoned) => {
            let (guard, status) = poisoned.into_inner();
            drop(guard);
            !status.timed_out()
        }
    }
}

/// Async form of [`wait_handover`] for the Linux monitor task.
pub async fn wait_handover_async(snapshot: u64, timeout: Duration) -> bool {
    if handover_generation() != snapshot {
        return true;
    }
    let notified = handover_notify().notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if handover_generation() != snapshot {
        return true;
    }
    tokio::time::timeout(timeout, notified).await.is_ok()
}

/// `CLOCK_BOOTTIME` in nanoseconds, which keeps advancing while the
/// host is suspended. `None` when the clock is unavailable, including
/// every non-Linux target.
pub fn boottime_ns() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a live local out-pointer; the call only
        // writes that struct.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
        if rc != 0 {
            return None;
        }
        let sec = u64::try_from(ts.tv_sec).ok()?;
        let nsec = u64::try_from(ts.tv_nsec).ok()?;
        Some(sec.saturating_mul(1_000_000_000).saturating_add(nsec))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// [`boottime_ns`] in microseconds.
pub fn boottime_us() -> Option<u64> {
    boottime_ns().map(|ns| ns / 1_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_round_trip_through_json() {
        for event in [
            PowerEvent::PreparingSleep { delay_ms: 4000 },
            PowerEvent::Resumed,
            PowerEvent::LidClosed,
            PowerEvent::LidOpened,
        ] {
            let text = serde_json::to_string(&event).unwrap();
            assert_eq!(serde_json::from_str::<PowerEvent>(&text).unwrap(), event);
        }
    }

    #[tokio::test]
    async fn broadcast_fans_out_to_every_subscriber() {
        let (tx, _) = tokio::sync::broadcast::channel::<PowerEvent>(16);
        let watcher = PowerWatcher { tx: tx.clone() };
        let mut first = watcher.subscribe();
        let mut second = watcher.subscribe();
        tx.send(PowerEvent::LidClosed).unwrap();
        assert_eq!(first.recv().await.unwrap(), PowerEvent::LidClosed);
        assert_eq!(second.recv().await.unwrap(), PowerEvent::LidClosed);
    }

    #[test]
    fn handover_wait_sees_a_prior_signal() {
        let snapshot = handover_generation();
        signal_handover_done();
        assert!(wait_handover(snapshot, Duration::from_millis(5)));
        assert_ne!(handover_generation(), snapshot);
    }

    #[tokio::test]
    async fn handover_signal_wakes_without_a_waiter_and_with_one() {
        signal_handover_done();
        let snapshot = handover_generation();
        assert!(wait_handover_async(snapshot.wrapping_sub(1), Duration::from_millis(5)).await);
        let wait =
            tokio::spawn(
                async move { wait_handover_async(snapshot, Duration::from_secs(2)).await },
            );
        signal_handover_done();
        assert!(wait.await.unwrap());
    }
}

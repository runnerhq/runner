//! Per-machine computer-use lock and framebuffer fanout.
//!
//! The lock takes an explicit clock so expiry tests do not sleep.
//! Frame pushes notify SSE subscribers with dirty PNG tiles. Nothing
//! here injects input into the host.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use runner_sandbox::a11y::{probe_a11y_backend, A11yProbe};
use runner_sandbox::display::{diff_dirty_tiles, DirtyTile, DEFAULT_TILE};

/// Who may act on a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArbitrationOwner {
    /// Nobody holds the lock.
    Idle,
    /// A person took control.
    HumanTakeover,
    /// An agent holds the lock.
    AgentActive,
}

/// One machine's lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArbitrationSnapshot {
    /// Monotonic generation. New machines start at 1.
    pub generation: u64,
    /// Current holder kind.
    pub owner: ArbitrationOwner,
    /// Holder identity. Empty when idle.
    pub owner_actor: String,
    /// When the hold ends, if it is timed.
    pub expires_at: Option<Instant>,
    /// Live read-only screen subscribers.
    pub ro_viewers: usize,
}

#[derive(Debug, Clone)]
struct Lease {
    generation: u64,
    owner: ArbitrationOwner,
    actor: String,
    expires_at: Option<Instant>,
    ro_viewers: usize,
}

impl Lease {
    fn fresh() -> Self {
        Self {
            generation: 1,
            owner: ArbitrationOwner::Idle,
            actor: String::new(),
            expires_at: None,
            ro_viewers: 0,
        }
    }

    fn snapshot(&self) -> ArbitrationSnapshot {
        ArbitrationSnapshot {
            generation: self.generation,
            owner: self.owner,
            owner_actor: self.actor.clone(),
            expires_at: self.expires_at,
            ro_viewers: self.ro_viewers,
        }
    }
}

/// Apply expiry. Returns true when this call changed the lock.
fn apply_expiry(lease: &mut Lease, now: Instant) -> bool {
    let Some(expires) = lease.expires_at else {
        return false;
    };
    if lease.owner == ArbitrationOwner::Idle || now < expires {
        return false;
    }
    lease.generation = lease.generation.saturating_add(1);
    lease.owner = ArbitrationOwner::Idle;
    lease.actor.clear();
    lease.expires_at = None;
    true
}

/// Per-machine human/agent lock.
#[derive(Debug, Default)]
pub struct ArbitrationLockRegistry {
    inner: Mutex<HashMap<String, Lease>>,
}

impl ArbitrationLockRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Lease>> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn ensure<'a>(map: &'a mut HashMap<String, Lease>, machine: &str) -> &'a mut Lease {
        map.entry(machine.to_string()).or_insert_with(Lease::fresh)
    }

    /// Current lock, creating an idle generation-1 row on first look.
    pub fn snapshot(&self, machine: &str, now: Instant) -> ArbitrationSnapshot {
        let mut map = self.lock();
        let lease = Self::ensure(&mut map, machine);
        apply_expiry(lease, now);
        lease.snapshot()
    }

    /// Take or refresh the lock.
    ///
    /// Human acquire preempts an agent. Agent acquire fails while an
    /// unexpired human hold is active. Every successful acquire bumps
    /// the generation by one.
    pub fn acquire(
        &self,
        machine: &str,
        owner_kind: ArbitrationOwner,
        actor: &str,
        ttl: Duration,
        now: Instant,
    ) -> Result<u64, String> {
        if owner_kind == ArbitrationOwner::Idle {
            return Err("acquire needs human or agent".to_string());
        }
        if actor.is_empty() {
            return Err("acquire needs an actor".to_string());
        }
        if ttl.is_zero() {
            return Err("acquire ttl must be positive".to_string());
        }
        let mut map = self.lock();
        let lease = Self::ensure(&mut map, machine);
        apply_expiry(lease, now);
        if owner_kind == ArbitrationOwner::AgentActive
            && lease.owner == ArbitrationOwner::HumanTakeover
        {
            return Err("human takeover".to_string());
        }
        lease.generation = lease.generation.saturating_add(1);
        lease.owner = owner_kind;
        lease.actor = actor.to_string();
        lease.expires_at = Some(now + ttl);
        Ok(lease.generation)
    }

    /// Return the lock to idle. Only the current actor may do this.
    pub fn hand_back(&self, machine: &str, actor: &str, now: Instant) -> Result<u64, String> {
        let mut map = self.lock();
        let lease = Self::ensure(&mut map, machine);
        apply_expiry(lease, now);
        if lease.owner == ArbitrationOwner::Idle {
            return Err("idle".to_string());
        }
        if lease.actor != actor {
            return Err("not holder".to_string());
        }
        lease.generation = lease.generation.saturating_add(1);
        lease.owner = ArbitrationOwner::Idle;
        lease.actor.clear();
        lease.expires_at = None;
        Ok(lease.generation)
    }

    /// Allow an action only for the current holder and generation.
    ///
    /// Expiry is applied first and bumps the generation, so a late
    /// caller hears `expired` rather than a stale match.
    pub fn fence_action(
        &self,
        machine: &str,
        expected_gen: u64,
        actor_kind: ArbitrationOwner,
        now: Instant,
    ) -> Result<u64, String> {
        let mut map = self.lock();
        let lease = Self::ensure(&mut map, machine);
        if apply_expiry(lease, now) {
            return Err("expired".to_string());
        }
        if lease.owner == ArbitrationOwner::Idle {
            return Err("idle".to_string());
        }
        if expected_gen != lease.generation {
            return Err("stale generation".to_string());
        }
        if lease.owner != actor_kind {
            if lease.owner == ArbitrationOwner::HumanTakeover {
                return Err("human takeover".to_string());
            }
            return Err("not holder".to_string());
        }
        Ok(lease.generation)
    }

    fn add_viewer(&self, machine: &str) {
        let mut map = self.lock();
        let lease = Self::ensure(&mut map, machine);
        lease.ro_viewers = lease.ro_viewers.saturating_add(1);
    }

    fn remove_viewer(&self, machine: &str) {
        let mut map = self.lock();
        if let Some(lease) = map.get_mut(machine) {
            lease.ro_viewers = lease.ro_viewers.saturating_sub(1);
        }
    }
}

/// One SSE frame of dirty tiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameEvent {
    /// Surface sequence after this push.
    pub seq: u64,
    /// Framebuffer width.
    pub width: u32,
    /// Framebuffer height.
    pub height: u32,
    /// Changed rectangles.
    pub tiles: Vec<DirtyTile>,
}

#[derive(Debug)]
struct Surface {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    seq: u64,
}

#[derive(Debug)]
struct DisplayInner {
    surfaces: HashMap<String, Surface>,
    subscribers: HashMap<String, Vec<mpsc::Sender<FrameEvent>>>,
}

/// Latest framebuffer per machine, fanned out as dirty tiles.
#[derive(Debug)]
pub struct DisplaySurfaceRegistry {
    inner: Mutex<DisplayInner>,
    locks: Arc<ArbitrationLockRegistry>,
}

/// Drops one screen subscriber and its viewer count.
pub struct ScreenSubscription {
    machine: String,
    rx: mpsc::Receiver<FrameEvent>,
    registry: Arc<DisplaySurfaceRegistry>,
}

impl ScreenSubscription {
    /// Next frame, if the producer is still alive.
    pub async fn recv(&mut self) -> Option<FrameEvent> {
        self.rx.recv().await
    }
}

impl Drop for ScreenSubscription {
    fn drop(&mut self) {
        self.registry.unsubscribe(&self.machine);
    }
}

impl DisplaySurfaceRegistry {
    fn new(locks: Arc<ArbitrationLockRegistry>) -> Self {
        Self {
            inner: Mutex::new(DisplayInner {
                surfaces: HashMap::new(),
                subscribers: HashMap::new(),
            }),
            locks,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DisplayInner> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Store `rgba` and return the dirty tiles. The first push is a
    /// full frame. Subscribers are notified with `try_send`.
    pub fn push(
        &self,
        machine: &str,
        width: u32,
        height: u32,
        rgba: &[u8],
    ) -> Result<Vec<DirtyTile>, String> {
        let mut inner = self.lock();
        let prev = inner.surfaces.get(machine).map(|surface| {
            (
                surface.rgba.clone(),
                surface.width,
                surface.height,
                surface.seq,
            )
        });
        let tiles = match &prev {
            Some((old, old_w, old_h, _)) if *old_w == width && *old_h == height => {
                diff_dirty_tiles(Some(old), rgba, width, height, DEFAULT_TILE)?
            }
            Some(_) => diff_dirty_tiles(None, rgba, width, height, DEFAULT_TILE)?,
            None => diff_dirty_tiles(None, rgba, width, height, DEFAULT_TILE)?,
        };
        let seq = prev
            .map(|(_, _, _, seq)| seq.saturating_add(1))
            .unwrap_or(1);
        inner.surfaces.insert(
            machine.to_string(),
            Surface {
                width,
                height,
                rgba: rgba.to_vec(),
                seq,
            },
        );
        if let Some(subs) = inner.subscribers.get_mut(machine) {
            let event = FrameEvent {
                seq,
                width,
                height,
                tiles: tiles.clone(),
            };
            subs.retain(|tx| tx.try_send(event.clone()).is_ok() || !tx.is_closed());
        }
        Ok(tiles)
    }

    /// Subscribe. The current snapshot, if any, is already queued.
    pub fn subscribe(self: &Arc<Self>, machine: &str) -> Result<ScreenSubscription, String> {
        let (tx, rx) = mpsc::channel(8);
        {
            let mut inner = self.lock();
            if let Some(surface) = inner.surfaces.get(machine) {
                let tiles = diff_dirty_tiles(
                    None,
                    &surface.rgba,
                    surface.width,
                    surface.height,
                    DEFAULT_TILE,
                )?;
                let _ = tx.try_send(FrameEvent {
                    seq: surface.seq,
                    width: surface.width,
                    height: surface.height,
                    tiles,
                });
            }
            inner
                .subscribers
                .entry(machine.to_string())
                .or_default()
                .push(tx);
        }
        self.locks.add_viewer(machine);
        Ok(ScreenSubscription {
            machine: machine.to_string(),
            rx,
            registry: Arc::clone(self),
        })
    }

    fn unsubscribe(&self, machine: &str) {
        self.locks.remove_viewer(machine);
    }
}

/// Shared computer-use state for one control plane.
#[derive(Debug)]
pub struct ComputerUseState {
    /// Human/agent lock.
    pub locks: Arc<ArbitrationLockRegistry>,
    /// Framebuffer fanout.
    pub displays: Arc<DisplaySurfaceRegistry>,
}

impl ComputerUseState {
    /// Empty lock and an empty framebuffer table.
    pub fn new() -> Self {
        let locks = Arc::new(ArbitrationLockRegistry::new());
        let displays = Arc::new(DisplaySurfaceRegistry::new(Arc::clone(&locks)));
        Self { locks, displays }
    }

    /// Headless accessibility probe. No bus is opened.
    pub fn a11y_probe(&self) -> A11yProbe {
        probe_a11y_backend()
    }
}

impl Default for ComputerUseState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arbitration_preempts_expires_and_fences_stale_generations() {
        let locks = ArbitrationLockRegistry::new();
        let t0 = Instant::now();
        let idle = locks.snapshot("box", t0);
        assert_eq!(idle.generation, 1);
        assert_eq!(idle.owner, ArbitrationOwner::Idle);

        let gen = locks
            .acquire(
                "box",
                ArbitrationOwner::AgentActive,
                "alice",
                Duration::from_secs(60),
                t0,
            )
            .unwrap();
        assert_eq!(gen, 2);
        assert_eq!(
            locks
                .fence_action("box", 1, ArbitrationOwner::AgentActive, t0)
                .unwrap_err(),
            "stale generation"
        );
        assert_eq!(
            locks
                .fence_action("box", 2, ArbitrationOwner::AgentActive, t0)
                .unwrap(),
            2
        );

        let human = locks
            .acquire(
                "box",
                ArbitrationOwner::HumanTakeover,
                "bob",
                Duration::from_secs(60),
                t0,
            )
            .unwrap();
        assert_eq!(human, 3);
        assert_eq!(
            locks
                .acquire(
                    "box",
                    ArbitrationOwner::AgentActive,
                    "alice",
                    Duration::from_secs(60),
                    t0,
                )
                .unwrap_err(),
            "human takeover"
        );
        assert_eq!(
            locks
                .fence_action("box", 3, ArbitrationOwner::AgentActive, t0)
                .unwrap_err(),
            "human takeover"
        );

        let handed = locks.hand_back("box", "bob", t0).unwrap();
        assert_eq!(handed, 4);
        assert_eq!(locks.snapshot("box", t0).owner, ArbitrationOwner::Idle);

        let again = locks
            .acquire(
                "box",
                ArbitrationOwner::AgentActive,
                "alice",
                Duration::from_secs(5),
                t0,
            )
            .unwrap();
        assert_eq!(again, 5);
        let later = t0 + Duration::from_secs(5);
        assert_eq!(
            locks
                .fence_action("box", 5, ArbitrationOwner::AgentActive, later)
                .unwrap_err(),
            "expired"
        );
        assert_eq!(locks.snapshot("box", later).generation, 6);
        assert_eq!(locks.snapshot("box", later).owner, ArbitrationOwner::Idle);
    }
}

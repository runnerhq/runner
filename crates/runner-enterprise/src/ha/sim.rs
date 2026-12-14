//! Deterministic fault-injection harness for HA fencing.
//!
//! [`SimObjectStore`] wraps a shared [super::object::MemoryObjectStore]
//! with a scripted fault program (torn writes, stale etags) and an
//! operation log, so split-brain, torn-checkpoint, and clock-skew
//! scenarios replay exactly without sleeps, sockets, or daemons.
//! [`SimClock`] is the manual wall clock the scenarios thread
//! through the coordinator's `now_ms` parameters.

use std::sync::{Arc, Mutex};

#[cfg(test)]
use super::object::ObjectCasHaBackend;
use super::object::{MemoryObjectStore, ObjectCasError, ObjectStore, ObjectVersion};
#[cfg(test)]
use super::{unix_ms, CoordinatorSnapshot, HaCoordinator, HaReject};

/// Scripted fault injector over a shared memory object map.
/// Clones share both the objects and the script.
pub struct SimObjectStore {
    inner: MemoryObjectStore,
    script: Arc<Mutex<SimScript>>,
}

impl Clone for SimObjectStore {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            script: Arc::clone(&self.script),
        }
    }
}

struct SimScript {
    /// Zero-based `put_if_match` op indexes that commit torn bytes.
    torn_puts: Vec<usize>,
    /// Next `get` calls that return a stale (losing) etag.
    stale_gets: usize,
    puts: usize,
    log: Vec<String>,
}

impl SimObjectStore {
    pub fn new() -> Self {
        Self::with_backing(MemoryObjectStore::new())
    }

    pub fn with_backing(inner: MemoryObjectStore) -> Self {
        Self {
            inner,
            script: Arc::new(Mutex::new(SimScript {
                torn_puts: Vec::new(),
                stale_gets: 0,
                puts: 0,
                log: Vec::new(),
            })),
        }
    }

    /// Program torn writes: the listed zero-based put indexes commit
    /// truncated bytes while still reporting success.
    pub fn torn_on_puts(&self, indexes: &[usize]) {
        self.script
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .torn_puts
            .extend_from_slice(indexes);
    }

    /// Program stale etags: the next `count` gets return the intact
    /// bytes with a losing etag, so the following conditional write
    /// fails its precondition exactly once per stale get.
    pub fn stale_etags(&self, count: usize) {
        self.script
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .stale_gets += count;
    }

    /// Operation log (`get <key>` / `put <key> #<n>[ torn]`).
    pub fn log(&self) -> Vec<String> {
        self.script
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .log
            .clone()
    }

    /// Shared backing map: the test heals torn objects and inspects
    /// raw bytes through this handle.
    pub fn backing(&self) -> &MemoryObjectStore {
        &self.inner
    }
}

impl Default for SimObjectStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjectStore for SimObjectStore {
    fn get(&self, key: &str) -> Result<Option<ObjectVersion>, String> {
        let mut script = self
            .script
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        script.log.push(format!("get {key}"));
        let stale = script.stale_gets > 0;
        if stale {
            script.stale_gets -= 1;
        }
        drop(script);
        let version = self.inner.get(key)?;
        if stale {
            // Intact bytes, losing etag: the next conditional
            // write off this basis fails its precondition.
            Ok(version.map(|mut version| {
                version.etag = format!("stale-{}", version.etag);
                version
            }))
        } else {
            Ok(version)
        }
    }

    fn put_if_match(
        &self,
        key: &str,
        bytes: &[u8],
        etag: Option<&str>,
    ) -> Result<String, ObjectCasError> {
        let mut script = self
            .script
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let index = script.puts;
        script.puts += 1;
        let torn = script.torn_puts.contains(&index);
        script.log.push(if torn {
            format!("put {key} #{index} torn")
        } else {
            format!("put {key} #{index}")
        });
        drop(script);
        if torn {
            // Truncated bytes, success report: the corruption
            // surfaces on the next read, like a real torn write.
            let cut = if bytes.len() > 2 {
                &bytes[..bytes.len() / 2]
            } else {
                b"{"
            };
            return self.inner.put_if_match(key, cut, etag);
        }
        self.inner.put_if_match(key, bytes, etag)
    }
}

/// Manual wall clock for deterministic lease lifecycles.
#[derive(Debug, Clone, Copy)]
pub struct SimClock {
    now_ms: u64,
}

impl SimClock {
    pub fn new(now_ms: u64) -> Self {
        Self { now_ms }
    }

    pub fn now(&self) -> u64 {
        self.now_ms
    }

    pub fn advance(&mut self, delta_ms: u64) {
        self.now_ms = self.now_ms.saturating_add(delta_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::super::HaEnvelope;
    use super::*;

    const KEY: &str = "envelope.json";

    fn sim_coordinator(store: SimObjectStore, node_id: &str, ttl_ms: u64) -> HaCoordinator {
        let backend = ObjectCasHaBackend::new(store, KEY).unwrap();
        HaCoordinator::open(
            Box::new(backend),
            node_id.to_string(),
            "active",
            ttl_ms,
            true,
        )
        .unwrap()
    }

    #[test]
    fn torn_write_fails_closed_then_heals() {
        let sim = SimObjectStore::new();
        let backing = sim.backing().clone();
        sim.torn_on_puts(&[1]);
        let coord = sim_coordinator(sim, "a", 60_000);
        // Put #0 commits cleanly; put #1 reports success but is torn.
        // (Real wall clock: `publish_snapshot` only admits a live holder.)
        let now_ms = unix_ms();
        coord.acquire_or_renew("a", now_ms, 60_000).unwrap();
        coord
            .publish_snapshot(CoordinatorSnapshot::default())
            .unwrap();
        // Every mutation path re-reads, so the torn object fails
        // closed with a typed decode error instead of acting blind.
        let err = coord
            .acquire_or_renew("a", now_ms, 60_000)
            .expect_err("torn fails");
        assert!(matches!(err, HaReject::Backend(_)), "{err:?}");
        assert!(err.message().contains("decode"), "{err:?}");
        // Healing through the shared backing map resumes the lease.
        let basis = backing.get(KEY).unwrap().unwrap();
        assert!(
            serde_json::from_slice::<HaEnvelope>(&basis.bytes).is_err(),
            "torn bytes do not decode"
        );
        let healed = serde_json::to_vec(&HaEnvelope {
            lease: coord.lease(),
            snapshot: coord.snapshot(),
        })
        .unwrap();
        backing
            .put_if_match(KEY, &healed, Some(&basis.etag))
            .unwrap();
        coord.acquire_or_renew("a", now_ms, 60_000).unwrap();
        assert_eq!(
            coord.require_active_token("a", now_ms).unwrap().0,
            coord.lease().term
        );
    }

    #[test]
    fn stale_etag_retries_once_then_wins() {
        let sim = SimObjectStore::new();
        let probe = sim.clone();
        let coord = sim_coordinator(sim, "a", 60_000);
        // Stale etags only bite once a basis exists: elect cleanly,
        // then renew through a skewed window. The renewal reads
        // three bases (reload lease, reload snapshot, write basis):
        // stale all three so the first conditional write loses and
        // the retry off the fresh re-read wins.
        coord.acquire_or_renew("a", 1_000, 60_000).unwrap();
        probe.stale_etags(3);
        let lease = coord.acquire_or_renew("a", 2_000, 60_000).unwrap();
        assert_eq!(lease.holder_id, "a");
        let log = probe.log();
        let puts = log.iter().filter(|line| line.starts_with("put ")).count();
        assert_eq!(puts, 3, "clean elect + lost race + winning retry: {log:?}");
    }

    #[test]
    fn persistent_skew_fails_closed_after_one_retry() {
        let sim = SimObjectStore::new();
        let probe = sim.clone();
        let coord = sim_coordinator(sim, "a", 60_000);
        coord.acquire_or_renew("a", 1_000, 60_000).unwrap();
        probe.stale_etags(usize::MAX / 2);
        let err = coord
            .acquire_or_renew("a", 2_000, 60_000)
            .expect_err("skew fails");
        assert_eq!(
            err,
            HaReject::Backend("ha object cas lost twice".to_string())
        );
    }

    #[test]
    fn partition_heal_detects_split_brain_without_clobber() {
        // Fork while empty, then let both sides elect themselves.
        let store_a = MemoryObjectStore::new();
        let store_b = store_a.fork();
        let backend_a = ObjectCasHaBackend::new(store_a.clone(), KEY).unwrap();
        let backend_b = ObjectCasHaBackend::new(store_b.clone(), KEY).unwrap();
        let coord_a =
            HaCoordinator::open(Box::new(backend_a), "a".to_string(), "active", 60_000, true)
                .unwrap();
        let coord_b =
            HaCoordinator::open(Box::new(backend_b), "b".to_string(), "active", 60_000, true)
                .unwrap();
        coord_a.acquire_or_renew("a", 1_000, 60_000).unwrap();
        coord_b.acquire_or_renew("b", 1_000, 60_000).unwrap();
        // Reunion: side A's object wins the replica. B's next
        // mutation must detect the foreign holder, never overwrite.
        let bytes_a = store_a.get(KEY).unwrap().unwrap().bytes;
        let basis_b = store_b.get(KEY).unwrap().unwrap();
        store_b
            .put_if_match(KEY, &bytes_a, Some(&basis_b.etag))
            .unwrap();
        assert_eq!(
            coord_b.acquire_or_renew("b", 2_000, 60_000),
            Err(HaReject::ForeignHolder {
                holder: "a".to_string()
            })
        );
        let reunited: HaEnvelope =
            serde_json::from_slice(&store_b.get(KEY).unwrap().unwrap().bytes).unwrap();
        assert_eq!(reunited.lease.holder_id, "a", "no clobber on heal");
        assert_eq!(
            coord_b.validate_fence("b", 1, 2_000),
            Err(HaReject::ForeignHolder {
                holder: "a".to_string()
            })
        );
        // Side A is unaffected: its token still admits.
        assert!(coord_a.require_active_token("a", 2_000).is_ok());
    }

    #[test]
    fn sim_clock_drives_expiry_and_renewal() {
        let mut clock = SimClock::new(1_000);
        let sim = SimObjectStore::new();
        let coord = sim_coordinator(sim, "a", 5_000);
        coord.acquire_or_renew("a", clock.now(), 5_000).unwrap();
        assert!(coord.require_active_token("a", clock.now()).is_ok());
        // Past the wall-clock TTL the token sheds without any sleep.
        clock.advance(5_000);
        assert_eq!(
            coord.require_active_token("a", clock.now()),
            Err(HaReject::NotHolder)
        );
        // Renewal at the advanced clock reopens the window.
        let renewed = coord.acquire_or_renew("a", clock.now(), 5_000).unwrap();
        assert_eq!(renewed.term, 2);
        assert!(coord.require_active_token("a", clock.now()).is_ok());
    }
}

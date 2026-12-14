//! Image pull orchestration: resolve a reference, fetch the layers
//! missing from the cache, and record the manifest. Tags resolve on
//! every pull (tags are mutable; digests pin); layer bytes download
//! only on cache miss. [`ensure_image`] is the original sequential
//! path (signature and record behavior intact; it pins layers
//! internally like the pooled path). [`ensure_image_with_diffs`]
//! is the pooled companion — bounded parallel downloads with
//! cross-task single-flight dedup, GC leases from resolution until
//! the record lands, and the verified config `diff_ids` chain
//! beside the resolution.

use std::collections::HashMap;
use std::sync::Arc;

use super::cache::{ImageStore, LayerCache, PinLease, StoredLayer, StoredManifest};
use super::download::{download_blob, download_blob_resumable};
use super::registry::{OciReference, RegistryClient, ResolvedImage};

/// Default pool width: four concurrent layer fetches saturate a
/// typical link without hammering small registries.
pub const DEFAULT_PULL_CONCURRENCY: usize = 4;
/// Pool width ceiling: registries rate-limit aggressively past a
/// handful of parallel blob streams.
pub const MAX_PULL_CONCURRENCY: usize = 8;

/// Bounded-parallel pull configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PullOptions {
    /// Concurrent layer downloads (clamped to `1..=8`).
    pub concurrency: usize,
}

impl Default for PullOptions {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_PULL_CONCURRENCY,
        }
    }
}

impl PullOptions {
    fn width(&self) -> usize {
        self.concurrency.clamp(1, MAX_PULL_CONCURRENCY)
    }
}

/// A pulled image with its verified config chain: the resolution
/// plus the config's `rootfs.diff_ids`, length-checked against the
/// manifest's layers (a tag that moved mid-pull fails instead of
/// recording a Frankenstein image).
#[derive(Debug, Clone)]
pub struct VerifiedPull {
    pub image: ResolvedImage,
    pub diff_ids: Vec<String>,
}

/// Best-effort heartbeat over the pull's pins after the fetch
/// phase: long pulls keep their protection fresh without failing
/// completed downloads over a clock-setting hiccup (the pin files
/// themselves are what [`LayerCache::live_pins`] reads).
fn heartbeat_pins(leases: &[PinLease]) {
    for lease in leases {
        let _ = lease.touch();
    }
}

/// Pull one image into the cache: resolve the current manifest,
/// download missing layers (cached layers skip the network), and
/// record the resolution. Returns the resolved image. Every layer
/// holds a GC pin from resolution until the manifest record lands
/// (mirroring [`ensure_image_with_diffs`]), so a concurrent
/// collector never evicts the pull's own bytes.
pub async fn ensure_image(
    client: &RegistryClient,
    cache: &LayerCache,
    store: &ImageStore,
    reference: &OciReference,
) -> Result<ResolvedImage, String> {
    let resolved = client.resolve(reference).await?;
    let mut leases: Vec<PinLease> = Vec::with_capacity(resolved.layers.len());
    for layer in &resolved.layers {
        leases.push(cache.acquire_pin(&layer.digest)?);
    }
    for layer in &resolved.layers {
        download_blob(client, reference, &layer.digest, layer.size, cache).await?;
    }
    heartbeat_pins(&leases);
    let pulled_at_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    store.write_manifest(
        &reference.normalized(),
        &StoredManifest {
            reference: reference.normalized(),
            manifest_digest: resolved.manifest_digest.clone(),
            layers: resolved
                .layers
                .iter()
                .map(|layer| StoredLayer {
                    digest: layer.digest.clone(),
                    size: layer.size,
                })
                .collect(),
            pulled_at_secs,
        },
    )?;
    drop(leases);
    Ok(resolved)
}

/// Pooled [`ensure_image`] companion: resolve, download missing
/// layers through a bounded single-flight pool (concurrent with
/// the config `diff_ids` fetch), verify the config chain length,
/// and record. Every layer — cached or freshly fetched — holds a
/// GC lease from resolution until the manifest record lands, so a
/// concurrent collector never evicts the pull's own bytes.
pub async fn ensure_image_with_diffs(
    client: &RegistryClient,
    cache: &LayerCache,
    store: &ImageStore,
    reference: &OciReference,
    options: PullOptions,
) -> Result<VerifiedPull, String> {
    let resolved = client.resolve(reference).await?;
    // One digest, one size: a manifest listing the same blob with
    // disagreeing sizes is lying — fail closed before any fetch.
    // (Same size twice is harmless: single-flight shares the one
    // download.)
    let mut sizes: HashMap<&str, u64> = HashMap::new();
    for layer in &resolved.layers {
        match sizes.get(layer.digest.as_str()) {
            Some(&size) if size == layer.size => {}
            Some(&size) => {
                return Err(format!(
                    "manifest lists {} with sizes {size} and {}",
                    layer.digest, layer.size
                ));
            }
            None => {
                sizes.insert(layer.digest.as_str(), layer.size);
            }
        }
    }
    // Pin every layer for the pull-to-record window (hits included:
    // a concurrent GC must not evict under our own unpack).
    let mut leases: Vec<PinLease> = Vec::with_capacity(resolved.layers.len());
    for layer in &resolved.layers {
        leases.push(cache.acquire_pin(&layer.digest)?);
    }
    let pool = SingleFlightBlobPool::new(options);
    let mut set = tokio::task::JoinSet::new();
    for layer in &resolved.layers {
        if cache.contains(&layer.digest, layer.size) {
            continue;
        }
        // Owned clones: workers are `'static`, and cloned clients
        // share one bearer token instead of re-authenticating per
        // layer.
        let pool = pool.clone();
        let worker = client.clone();
        let reference = reference.clone();
        let cache = cache.clone();
        let digest = layer.digest.clone();
        let size = layer.size;
        set.spawn(async move { pool.fetch(&worker, &reference, &digest, size, &cache).await });
    }
    // Layer downloads drain concurrently with the config fetch (the
    // config rides outside the pool: one small document, no permit
    // needed). Layer errors take precedence on joint failure.
    let drain = async {
        let mut first_error: Option<String> = None;
        while let Some(outcome) = set.join_next().await {
            match outcome {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                    set.abort_all();
                    break;
                }
                Err(e) => {
                    // Our own abort cancels stragglers (expected); a
                    // panic is a bug and fails loud.
                    if !e.is_cancelled() {
                        if first_error.is_none() {
                            first_error = Some(format!("pull worker failed: {e}"));
                        }
                        set.abort_all();
                        break;
                    }
                }
            }
        }
        first_error
    };
    let (first_error, config_bytes) =
        tokio::join!(drain, client.read_config_blob(reference, &resolved.config));
    if let Some(error) = first_error {
        return Err(error);
    }
    heartbeat_pins(&leases);
    let diff_ids = super::registry::parse_rootfs_diff_ids(&config_bytes?)?;
    if diff_ids.len() != resolved.layers.len() {
        return Err(format!(
            "config describes {} layers but the manifest lists {} (tag moved mid-pull?)",
            diff_ids.len(),
            resolved.layers.len()
        ));
    }
    let pulled_at_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    store.write_manifest(
        &reference.normalized(),
        &StoredManifest {
            reference: reference.normalized(),
            manifest_digest: resolved.manifest_digest.clone(),
            layers: resolved
                .layers
                .iter()
                .map(|layer| StoredLayer {
                    digest: layer.digest.clone(),
                    size: layer.size,
                })
                .collect(),
            pulled_at_secs,
        },
    )?;
    drop(leases);
    Ok(VerifiedPull {
        image: resolved,
        diff_ids,
    })
}

/// Bounded blob-download pool with single-flight dedup: at most
/// `width` downloads in flight, and concurrent fetches of one
/// digest share the single download (followers await the leader's
/// `watch` broadcast instead of re-downloading). Cache hits return
/// without touching the pool. Cloneable and shareable across
/// tasks; each pull builds its own.
#[derive(Debug, Clone)]
pub struct SingleFlightBlobPool {
    inner: Arc<PoolInner>,
}

#[derive(Debug)]
struct PoolInner {
    semaphore: tokio::sync::Semaphore,
    flights:
        tokio::sync::Mutex<HashMap<String, tokio::sync::watch::Receiver<Option<FetchOutcome>>>>,
}

/// One flight's broadcast result: shared by leader and followers.
type FetchOutcome = Result<std::path::PathBuf, String>;

/// Attach outcome: lead a new flight (holding its sender) or
/// follow a live one. The map holds receivers only, so a vanished
/// leader is observable (the followers' `changed()` errors).
enum FlightRole {
    Lead(tokio::sync::watch::Sender<Option<FetchOutcome>>),
    Follow(tokio::sync::watch::Receiver<Option<FetchOutcome>>),
}

impl SingleFlightBlobPool {
    pub fn new(options: PullOptions) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                semaphore: tokio::sync::Semaphore::new(options.width()),
                flights: tokio::sync::Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Fetch one blob into the cache, sharing in-flight work for
    /// the same digest. A follower whose leader vanishes (abort)
    /// drops the stale flight and re-enters (attaching to a new
    /// flight or leading one) instead of hanging.
    pub async fn fetch(
        &self,
        client: &RegistryClient,
        reference: &OciReference,
        digest: &str,
        size: u64,
        cache: &LayerCache,
    ) -> Result<std::path::PathBuf, String> {
        'fetch: loop {
            if cache.contains(digest, size) {
                return cache.path_for(digest);
            }
            let role = {
                let mut flights = self.inner.flights.lock().await;
                if let Some(rx) = flights.get(digest) {
                    FlightRole::Follow(rx.clone())
                } else {
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    flights.insert(digest.to_string(), rx);
                    FlightRole::Lead(tx)
                }
            };
            match role {
                FlightRole::Lead(tx) => {
                    // Bound the download, broadcast the outcome,
                    // then release the flight. Every path sends
                    // (followers never hang on a live leader);
                    // aborts drop the sender, and followers detect
                    // that below and re-enter.
                    let _permit = self
                        .inner
                        .semaphore
                        .acquire()
                        .await
                        .map_err(|_| "pull pool semaphore closed".to_string())?;
                    let outcome =
                        download_blob_resumable(client, reference, digest, size, cache).await;
                    let _ = tx.send(Some(outcome.clone()));
                    self.inner.flights.lock().await.remove(digest);
                    return outcome;
                }
                FlightRole::Follow(mut rx) => loop {
                    if let Some(outcome) = (*rx.borrow()).clone() {
                        return outcome;
                    }
                    if rx.changed().await.is_err() {
                        // Leader vanished without sending: drop the
                        // stale flight (a new leader's waiters hold
                        // live receivers, unaffected) and re-enter.
                        self.inner.flights.lock().await.remove(digest);
                        continue 'fetch;
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(bytes);
        format!("sha256:{:x}", hasher.finalize())
    }

    /// Scripted registry: one manifest document plus content blobs,
    /// with per-blob delays and in-flight gauges for pool tests.
    /// Connections handle concurrently (one task each) so client
    /// parallelism is genuinely observable.
    #[derive(Clone)]
    struct RegistryScript {
        manifest: Vec<u8>,
        blobs: HashMap<String, Vec<u8>>,
        missing: std::collections::HashSet<String>,
        delay_per_blob: std::time::Duration,
        in_flight: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        max_in_flight: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        blob_hits: std::sync::Arc<std::sync::Mutex<HashMap<String, usize>>>,
        manifest_hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    struct MockRegistry {
        base: String,
        script: RegistryScript,
    }

    async fn spawn_mock_registry(script: RegistryScript) -> MockRegistry {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("127.0.0.1:{port}");
        let serving = script.clone();
        tokio::spawn(async move {
            let script = serving;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let script = script.clone();
                tokio::spawn(async move {
                    let mut sock = sock;
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while head.len() < 8192 {
                        match sock.read(&mut byte).await {
                            Ok(1) => {
                                head.push(byte[0]);
                                if head.ends_with(b"\r\n\r\n") {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    let head = String::from_utf8_lossy(&head).to_string();
                    if head.contains("/manifests/") {
                        script
                            .manifest_hits
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = sock
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\ncontent-type: application/vnd.oci.image.manifest.v1+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                    script.manifest.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                        let _ = sock.write_all(&script.manifest).await;
                        return;
                    }
                    let Some(digest) = head
                        .split("/blobs/")
                        .nth(1)
                        .and_then(|rest| rest.split_whitespace().next().map(str::to_string))
                    else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                            .await;
                        return;
                    };
                    // In-flight gauge spans the whole blob serve.
                    let in_flight = script
                        .in_flight
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        + 1;
                    script
                        .max_in_flight
                        .fetch_max(in_flight, std::sync::atomic::Ordering::SeqCst);
                    struct Guard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
                    impl Drop for Guard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    let _guard = Guard(script.in_flight.clone());
                    tokio::time::sleep(script.delay_per_blob).await;
                    if script.missing.contains(&digest) {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let Some(body) = script.blobs.get(&digest) else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                            .await;
                        return;
                    };
                    *script
                        .blob_hits
                        .lock()
                        .unwrap()
                        .entry(digest.clone())
                        .or_insert(0) += 1;
                    // No `Range` support: the pool flow never sends
                    // ranges unless a stall resumes, which these
                    // tests never trigger.
                    let _ = sock
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                    let _ = sock.write_all(body).await;
                });
            }
        });
        MockRegistry { base, script }
    }

    fn script(blobs: &[Vec<u8>], manifest: Vec<u8>) -> RegistryScript {
        let mut map = HashMap::new();
        for body in blobs {
            map.insert(sha256_hex(body), body.clone());
        }
        RegistryScript {
            manifest,
            blobs: map,
            missing: std::collections::HashSet::new(),
            delay_per_blob: std::time::Duration::ZERO,
            in_flight: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_in_flight: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            blob_hits: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
            manifest_hits: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Config document describing `n` layers (diff IDs are valid
    /// but contentless: the pull only checks the chain length).
    fn config_doc(n: usize) -> Vec<u8> {
        let ids: Vec<String> = (0..n).map(|i| format!("sha256:{i:064x}")).collect();
        serde_json::to_vec(&serde_json::json!({"rootfs": {"diff_ids": ids}})).unwrap()
    }

    fn manifest_doc(config: &[u8], layers: &[Vec<u8>]) -> Vec<u8> {
        let layer_descs: Vec<serde_json::Value> = layers
            .iter()
            .map(|body| {
                serde_json::json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": sha256_hex(body),
                    "size": body.len(),
                })
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": sha256_hex(config),
                "size": config.len(),
            },
            "layers": layer_descs,
        }))
        .unwrap()
    }

    fn pull_ref(base: &str) -> OciReference {
        OciReference::parse(&format!("{base}/library/pool:test")).unwrap()
    }

    fn test_cache(dir: &std::path::Path) -> (LayerCache, ImageStore) {
        let cache = LayerCache::new(dir.join("layers"));
        let store = ImageStore::new(cache.dir());
        (cache, store)
    }

    #[tokio::test]
    async fn pooled_pull_downloads_and_records() {
        let dir = runner_core::test_support::TempDir::new("pull-pool").unwrap();
        let layers: Vec<Vec<u8>> = (0..4).map(|i| vec![i as u8; 2048]).collect();
        let config = config_doc(4);
        let manifest = manifest_doc(&config, &layers);
        let mut blobs = layers.clone();
        blobs.push(config);
        let mut registry = script(&blobs, manifest);
        registry.delay_per_blob = std::time::Duration::from_millis(200);
        let server = spawn_mock_registry(registry).await;
        let (cache, store) = test_cache(dir.path());
        let verified = ensure_image_with_diffs(
            &RegistryClient::new(),
            &cache,
            &store,
            &pull_ref(&server.base),
            PullOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(verified.image.layers.len(), 4);
        assert_eq!(verified.diff_ids.len(), 4);
        // Every layer committed byte-exact.
        for body in &layers {
            let digest = sha256_hex(body);
            assert_eq!(
                std::fs::read(cache.path_for(&digest).unwrap()).unwrap(),
                *body
            );
        }
        // Manifest recorded once.
        let record = store
            .read_manifest(&pull_ref(&server.base).normalized())
            .unwrap();
        assert_eq!(record.layers.len(), 4);
        // All four layers overlapped the concurrent config fetch
        // (each slept 200ms behind the gauge): five in flight.
        assert_eq!(
            server
                .script
                .max_in_flight
                .load(std::sync::atomic::Ordering::SeqCst),
            5
        );
        // Leases released with the pull.
        assert!(cache.live_pins().is_empty());
    }

    #[tokio::test]
    async fn concurrency_cap_bounds_in_flight() {
        let dir = runner_core::test_support::TempDir::new("pull-cap").unwrap();
        let layers: Vec<Vec<u8>> = (0..6).map(|i| vec![i as u8; 1024]).collect();
        let config = config_doc(6);
        let manifest = manifest_doc(&config, &layers);
        let mut blobs = layers.clone();
        blobs.push(config);
        let mut registry = script(&blobs, manifest);
        registry.delay_per_blob = std::time::Duration::from_millis(150);
        let server = spawn_mock_registry(registry).await;
        let (cache, store) = test_cache(dir.path());
        ensure_image_with_diffs(
            &RegistryClient::new(),
            &cache,
            &store,
            &pull_ref(&server.base),
            PullOptions { concurrency: 2 },
        )
        .await
        .unwrap();
        // Two layer slots plus the outside-pool config fetch.
        assert_eq!(
            server
                .script
                .max_in_flight
                .load(std::sync::atomic::Ordering::SeqCst),
            3
        );
    }

    #[tokio::test]
    async fn duplicate_layers_download_once() {
        let dir = runner_core::test_support::TempDir::new("pull-dedup").unwrap();
        let body = vec![42u8; 1024];
        let config = config_doc(2);
        // Same blob listed twice (same size): one fetch.
        let manifest = manifest_doc(&config, &[body.clone(), body.clone()]);
        let server = spawn_mock_registry(script(&[body.clone(), config], manifest)).await;
        let (cache, store) = test_cache(dir.path());
        let verified = ensure_image_with_diffs(
            &RegistryClient::new(),
            &cache,
            &store,
            &pull_ref(&server.base),
            PullOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(verified.image.layers.len(), 2);
        assert_eq!(
            server.script.blob_hits.lock().unwrap()[&sha256_hex(&body)],
            1
        );
        // Same digest with disagreeing sizes: lying manifest, no fetch.
        let config = config_doc(2);
        let lying_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": sha256_hex(&config),
                "size": config.len(),
            },
            "layers": [
                {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                 "digest": sha256_hex(&body), "size": body.len()},
                {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                 "digest": sha256_hex(&body), "size": body.len() + 1},
            ],
        }))
        .unwrap();
        let server = spawn_mock_registry(script(&[body.clone(), config], lying_bytes)).await;
        let dir = runner_core::test_support::TempDir::new("pull-dedup-lie").unwrap();
        let (cache, store) = test_cache(dir.path());
        let err = ensure_image_with_diffs(
            &RegistryClient::new(),
            &cache,
            &store,
            &pull_ref(&server.base),
            PullOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("sizes"), "{err}");
        // Validation precedes every fetch: nothing but the manifest.
        assert!(server.script.blob_hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn failed_layer_aborts_without_record() {
        let dir = runner_core::test_support::TempDir::new("pull-fail").unwrap();
        let layers: Vec<Vec<u8>> = (0..3).map(|i| vec![i as u8; 512]).collect();
        let config = config_doc(3);
        let manifest = manifest_doc(&config, &layers);
        let mut blobs = layers.clone();
        blobs.push(config);
        let mut registry = script(&blobs, manifest);
        registry.missing.insert(sha256_hex(&layers[1]));
        let server = spawn_mock_registry(registry).await;
        let (cache, store) = test_cache(dir.path());
        let err = ensure_image_with_diffs(
            &RegistryClient::new(),
            &cache,
            &store,
            &pull_ref(&server.base),
            PullOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("not found"), "{err}");
        assert!(store
            .read_manifest(&pull_ref(&server.base).normalized())
            .is_none());
    }

    #[tokio::test]
    async fn cache_hits_skip_blob_fetches() {
        let dir = runner_core::test_support::TempDir::new("pull-hits").unwrap();
        let layers: Vec<Vec<u8>> = (0..2).map(|i| vec![i as u8; 512]).collect();
        let config = config_doc(2);
        let manifest = manifest_doc(&config, &layers);
        let mut blobs = layers.clone();
        blobs.push(config);
        let server = spawn_mock_registry(script(&blobs, manifest)).await;
        let (cache, store) = test_cache(dir.path());
        let client = RegistryClient::new();
        let reference = pull_ref(&server.base);
        ensure_image_with_diffs(&client, &cache, &store, &reference, PullOptions::default())
            .await
            .unwrap();
        let layer_hits: usize = layers
            .iter()
            .map(|body| server.script.blob_hits.lock().unwrap()[&sha256_hex(body)])
            .sum();
        assert_eq!(layer_hits, 2);
        // Second pull re-resolves (manifest + config) but never
        // re-fetches a layer blob.
        ensure_image_with_diffs(&client, &cache, &store, &reference, PullOptions::default())
            .await
            .unwrap();
        let layer_hits: usize = layers
            .iter()
            .map(|body| server.script.blob_hits.lock().unwrap()[&sha256_hex(body)])
            .sum();
        assert_eq!(layer_hits, 2);
        assert_eq!(
            server
                .script
                .manifest_hits
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
    }

    #[tokio::test]
    async fn config_layer_count_mismatch_fails() {
        let dir = runner_core::test_support::TempDir::new("pull-frank").unwrap();
        let layers: Vec<Vec<u8>> = (0..2).map(|i| vec![i as u8; 512]).collect();
        // Config describes one layer; the manifest lists two.
        let config = config_doc(1);
        let manifest = manifest_doc(&config, &layers);
        let mut blobs = layers.clone();
        blobs.push(config);
        let server = spawn_mock_registry(script(&blobs, manifest)).await;
        let (cache, store) = test_cache(dir.path());
        let err = ensure_image_with_diffs(
            &RegistryClient::new(),
            &cache,
            &store,
            &pull_ref(&server.base),
            PullOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("config describes 1 layers"), "{err}");
        // The config raced the layers (all fetched); nothing recorded.
        assert_eq!(server.script.blob_hits.lock().unwrap().len(), 3);
        assert!(store
            .read_manifest(&pull_ref(&server.base).normalized())
            .is_none());
    }

    #[test]
    fn pull_options_clamp_width() {
        assert_eq!(PullOptions::default().width(), 4);
        assert_eq!(PullOptions { concurrency: 0 }.width(), 1);
        assert_eq!(PullOptions { concurrency: 1 }.width(), 1);
        assert_eq!(PullOptions { concurrency: 8 }.width(), 8);
        assert_eq!(PullOptions { concurrency: 99 }.width(), 8);
    }

    #[tokio::test]
    async fn single_flight_shares_one_download() {
        // Two tasks, one digest, one slow download: the follower
        // shares the leader's flight instead of re-downloading.
        // (The duplicate-layers test covers this through the pull;
        // here the pool is driven directly for a tight assertion.)
        let dir = runner_core::test_support::TempDir::new("pull-flight").unwrap();
        let body = vec![53u8; 4096];
        let digest = sha256_hex(&body);
        let config = config_doc(1);
        let manifest = manifest_doc(&config, std::slice::from_ref(&body));
        let mut blobs = vec![body.clone()];
        blobs.push(config);
        let mut registry = script(&blobs, manifest);
        registry.delay_per_blob = std::time::Duration::from_millis(150);
        let server = spawn_mock_registry(registry).await;
        let (cache, _store) = test_cache(dir.path());
        let client = RegistryClient::new();
        let reference = pull_ref(&server.base);
        let pool = SingleFlightBlobPool::new(PullOptions::default());
        let (first, second) = tokio::join!(
            pool.fetch(&client, &reference, &digest, body.len() as u64, &cache),
            pool.fetch(&client, &reference, &digest, body.len() as u64, &cache),
        );
        assert_eq!(first.unwrap(), second.unwrap());
        assert_eq!(
            std::fs::read(cache.path_for(&digest).unwrap()).unwrap(),
            body
        );
        // One flight served both callers.
        assert_eq!(server.script.blob_hits.lock().unwrap()[&digest], 1);
    }
}

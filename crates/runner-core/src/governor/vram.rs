//! Read-only accelerator telemetry + host capability detection.
//!
//! Zero-dependency sensing for routing and donor gating: VRAM totals
//! (sysfs / NVML / Metal, whichever answers first) and capability
//! tokens (`gpu`, `cuda`, `metal`, `rocm`, `kvm`). Everything here is
//! read-only and fail-open: unknown hardware reports `None`/empty,
//! never an error — callers decide whether unknown blocks (GPU jobs
//! fail closed on unknown VRAM; CPU jobs never notice).

#[cfg(target_os = "linux")]
use std::path::Path;

/// Stable per-device identity for hold pinning and usage
/// attribution.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DeviceId {
    /// NVML device index.
    Cuda(u32),
    /// DRM card name (`card0`).
    Rocm(String),
    /// Unattributed/aggregate device (Metal, or summed readings
    /// that name no single card).
    Shared,
}

impl DeviceId {
    /// Stable key (`cuda:0`, `rocm:card0`, `shared`) for hold
    /// records and logs.
    pub fn key(&self) -> String {
        match self {
            DeviceId::Cuda(index) => format!("cuda:{index}"),
            DeviceId::Rocm(card) => format!("rocm:{card}"),
            DeviceId::Shared => "shared".to_string(),
        }
    }
}

/// One VRAM reading in megabytes (a single device, or a
/// host-aggregate sum tagged [`DeviceId::Shared`]). `free_mb` is
/// `None` where only totals are known (macOS Metal reports
/// per-process allocation, never host-wide free — callers must
/// not mistake it for headroom).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VramSample {
    pub id: DeviceId,
    pub total_mb: u64,
    pub free_mb: Option<u64>,
}

/// A device picked to back one job: its identity plus the live
/// budget the reserve checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePick {
    pub device_id: DeviceId,
    pub total_mb: u64,
    pub live_free_mb: u64,
}

/// Post-spawn GPU identity sinks: the worker supervisor fills
/// these right after spawn so VRAM holds can attribute device
/// usage to the job's process tree. All zero/empty until filled.
#[derive(Debug, Clone, Default)]
pub struct SpawnPidSinks {
    /// Worker root PID (0 = not yet spawned).
    pub pid: std::sync::Arc<std::sync::atomic::AtomicU32>,
    /// Windows job object for descendant enumeration (`None` =
    /// unset or already released). Shared by `Arc` so measurement
    /// holds the object alive across its own syscalls — raw handle
    /// values would race `CloseHandle` and OS recycling.
    #[cfg(windows)]
    pub job_object:
        std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<super::windows::JobObject>>>>,
}

/// One hold's measurement inputs, cloned off-lock for a detached
/// batch settle pass.
#[derive(Debug, Clone)]
pub struct HoldMeasureTarget {
    pub id: u64,
    pub sinks: SpawnPidSinks,
}

/// One settled hold measurement: the hold id plus `Some` fresh
/// per-device observations, or `None` when the worker is
/// dead/unreadable (the hold resets, then releases).
pub type SettledEntry = (u64, Option<std::collections::HashMap<DeviceId, u64>>);

impl SpawnPidSinks {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Routable host accelerator capabilities: advertised VRAM plus
/// capability tokens. Built fresh per decision (cheap reads).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCapabilities {
    /// Usable VRAM in MB, summed across vendors (`None` =
    /// unsensed). Display only (`runner doctor`); matching uses
    /// per-device samples, never this sum.
    pub vram_mb: Option<u64>,
    /// Currently free VRAM in MB, summed across vendors
    /// (`None` = unsensed). Display only, as above.
    pub vram_free_mb: Option<u64>,
    /// Per-device NVIDIA samples (NVML, in index order). `cuda`
    /// jobs authorize against ONE fitting device here.
    pub cuda_devices: Vec<VramSample>,
    /// Per-device AMD samples (amdgpu sysfs DRM, in walk order).
    /// `rocm` jobs authorize against ONE fitting device here.
    pub rocm_devices: Vec<VramSample>,
    /// ALL AMD DRM card names in deterministic sorted order,
    /// including unreadable cards (which never appear in
    /// `rocm_devices`): the ROCr ordinal table.
    pub rocm_ordinals: Vec<String>,
    /// Capability tokens: subset of `gpu/cuda/metal/rocm/kvm`.
    pub capabilities: Vec<String>,
}

/// Highest-headroom device in a vendor list, if any (ties break
/// toward the bigger total, then the earlier entry —
/// deterministic across polls).
fn best_device(devices: &[VramSample]) -> Option<&VramSample> {
    let mut best: Option<&VramSample> = None;
    for sample in devices {
        let key = |d: &VramSample| (d.free_mb.unwrap_or(d.total_mb), d.total_mb);
        if best.is_none_or(|b| key(sample) > key(b)) {
            best = Some(sample);
        }
    }
    best
}

/// Sum per-device samples into one aggregate reading (`None`
/// when no device was sensed; unknown-free devices proxy their
/// total, as elsewhere). Aggregates carry [`DeviceId::Shared`].
#[cfg(any(target_os = "linux", windows))]
fn sum_device_samples(devices: &[VramSample]) -> Option<VramSample> {
    if devices.is_empty() {
        return None;
    }
    Some(VramSample {
        id: DeviceId::Shared,
        total_mb: devices
            .iter()
            .map(|d| d.total_mb)
            .fold(0u64, u64::saturating_add),
        free_mb: Some(
            devices
                .iter()
                .map(|d| d.free_mb.unwrap_or(d.total_mb))
                .fold(0u64, u64::saturating_add),
        ),
    })
}

/// Sense host VRAM now, or `None` when no source answers.
pub fn sense_vram() -> Option<VramSample> {
    #[cfg(target_os = "linux")]
    {
        sense_vram_under(Path::new("/sys/class/drm")).or_else(sense_vram_nvml)
    }
    #[cfg(windows)]
    {
        sense_vram_nvml()
    }
    #[cfg(target_os = "macos")]
    {
        sense_vram_metal()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

/// Clamp advertised VRAM through the operator donor cap: `None`
/// unless a cap is configured AND hardware is sensed (a fresh
/// join advertises nothing until the operator opts in, so GPU
/// peers never lure jobs they must refuse).
pub fn clamp_advertised_vram(donor_cap_mb: Option<u64>, sensed_mb: Option<u64>) -> Option<u64> {
    match (donor_cap_mb, sensed_mb) {
        (Some(cap), Some(hardware)) => Some(cap.min(hardware)),
        _ => None,
    }
}

impl HostCapabilities {
    /// Effective free VRAM: sensed free, else sensed total as a
    /// conservative proxy (macOS reports no host-wide free), else
    /// unknown. Callers fail GPU jobs closed on unknown.
    pub fn effective_free_mb(&self) -> Option<u64> {
        self.vram_free_mb.or(self.vram_mb)
    }

    /// Pick the device(s) backing a job with these tokens at
    /// this floor: the highest-headroom fitting device per
    /// required vendor (total AND effective-free each cover the
    /// floor), both vendors for dual jobs, or the Shared
    /// aggregate pseudo-device on device-less hosts (Metal).
    /// Empty means fail closed. Routing and reservation share
    /// this picker, so placement can never disagree between
    /// them. (Callers skip matching entirely for zero floors —
    /// CPU/KVM jobs never need a device.)
    pub fn pick_devices(&self, tokens: &[String], need_mb: u64) -> Vec<DevicePick> {
        let wants = |token: &str| tokens.iter().any(|have| have == token);
        // Eligibility needs total AND effective-free (free
        // proxies total where unsensed).
        let fits = |sample: &VramSample| {
            sample.total_mb >= need_mb && sample.free_mb.unwrap_or(sample.total_mb) >= need_mb
        };
        let pick = |sample: &VramSample| DevicePick {
            device_id: sample.id.clone(),
            total_mb: sample.total_mb,
            live_free_mb: sample.free_mb.unwrap_or(sample.total_mb),
        };
        match (wants("cuda"), wants("rocm")) {
            // Dual-vendor: BOTH sides pin a fitting device, or the
            // whole pick fails (atomic at the hold).
            (true, true) => match (
                best_device(&self.cuda_devices).filter(|d| fits(d)),
                best_device(&self.rocm_devices).filter(|d| fits(d)),
            ) {
                (Some(cuda), Some(rocm)) => vec![pick(cuda), pick(rocm)],
                _ => Vec::new(),
            },
            (true, false) => best_device(&self.cuda_devices)
                .filter(|d| fits(d))
                .map(|d| vec![pick(d)])
                .unwrap_or_default(),
            (false, true) => best_device(&self.rocm_devices)
                .filter(|d| fits(d))
                .map(|d| vec![pick(d)])
                .unwrap_or_default(),
            (false, false) => {
                // Cross-vendor ties break toward cuda (explicit
                // compare — `max` keeps the LAST maximum).
                let cuda_best = best_device(&self.cuda_devices).filter(|d| fits(d));
                let rocm_best = best_device(&self.rocm_devices).filter(|d| fits(d));
                match (cuda_best, rocm_best) {
                    (Some(c), Some(r)) => {
                        let key = |d: &VramSample| (d.free_mb.unwrap_or(d.total_mb), d.total_mb);
                        vec![pick(if key(r) > key(c) { r } else { c })]
                    }
                    (Some(device), None) | (None, Some(device)) => vec![pick(device)],
                    (None, None) => self.shared_fallback_pick(need_mb),
                }
            }
        }
    }

    /// Shared-aggregate fallback for device-less hosts (Metal):
    /// the aggregate stands in as one pseudo-device. Discrete
    /// cards sensed but unfitting fail closed (empty) — the
    /// aggregate must never authorize a job no single card can
    /// back.
    fn shared_fallback_pick(&self, need_mb: u64) -> Vec<DevicePick> {
        if !self.cuda_devices.is_empty() || !self.rocm_devices.is_empty() {
            return Vec::new();
        }
        match (self.vram_mb, self.vram_free_mb.or(self.vram_mb)) {
            (Some(total), Some(free)) if total >= need_mb && free >= need_mb => {
                vec![DevicePick {
                    device_id: DeviceId::Shared,
                    total_mb: total,
                    live_free_mb: free,
                }]
            }
            _ => Vec::new(),
        }
    }

    /// Child env pinning a job to its picked devices: CUDA picks
    /// emit `CUDA_DEVICE_ORDER` + `CUDA_VISIBLE_DEVICES` indices,
    /// ROCm picks emit `ROCR_VISIBLE_DEVICES` ordinals resolved
    /// against this host's `rocm_ordinals` table. Shared picks and
    /// empty input emit nothing (CPU/KVM jobs never constrain
    /// devices); unresolvable cards skip.
    pub fn placement_env(&self, picks: &[DevicePick]) -> Vec<(String, String)> {
        let mut cuda: Vec<String> = Vec::new();
        let mut rocm: Vec<String> = Vec::new();
        for pick in picks {
            match &pick.device_id {
                DeviceId::Cuda(index) => cuda.push(index.to_string()),
                DeviceId::Rocm(card) => {
                    if let Some(ordinal) = self.rocm_ordinal(card) {
                        rocm.push(ordinal.to_string());
                    }
                }
                DeviceId::Shared => {}
            }
        }
        let mut env = Vec::new();
        if !cuda.is_empty() {
            env.push(("CUDA_DEVICE_ORDER".to_string(), "PCI_BUS_ID".to_string()));
            env.push(("CUDA_VISIBLE_DEVICES".to_string(), cuda.join(",")));
        }
        if !rocm.is_empty() {
            env.push(("ROCR_VISIBLE_DEVICES".to_string(), rocm.join(",")));
        }
        env
    }

    /// ROCr ordinal for one DRM card name: its position in the
    /// host `rocm_ordinals` table (which includes unreadable
    /// cards, so ordinals match the ROCr device order). Caps
    /// built without a table (empty ordinals) fall back to the
    /// sorted `rocm_devices` order; a missing card skips.
    fn rocm_ordinal(&self, card: &str) -> Option<usize> {
        if let Some(ordinal) = self.rocm_ordinals.iter().position(|o| o == card) {
            return Some(ordinal);
        }
        if !self.rocm_ordinals.is_empty() {
            return None;
        }
        let mut names: Vec<&str> = self
            .rocm_devices
            .iter()
            .filter_map(|s| match &s.id {
                DeviceId::Rocm(card) => Some(card.as_str()),
                _ => None,
            })
            .collect();
        names.sort_by_key(|name| drm_card_name_sort_key(name));
        names.iter().position(|name| *name == card)
    }

    /// Settled device placement for one job: pick on this host
    /// capped by live hold liabilities (so committed cards are
    /// skipped), re-anchor budgets to raw telemetry for the
    /// reserve check, and derive the child env from the picks.
    /// Pure composition so donor routing unit-tests without
    /// hardware; empty picks (or env) means fail closed.
    pub fn placed_picks(
        &self,
        liabilities: &std::collections::HashMap<DeviceId, u64>,
        capabilities: &[String],
        needed_mb: u64,
    ) -> (Vec<DevicePick>, Vec<(String, String)>) {
        let routed = self.with_committed_vram_holds(liabilities);
        let picks = self.reanchor_picks(&routed.pick_devices(capabilities, needed_mb));
        let env = self.placement_env(&picks);
        (picks, env)
    }

    /// Re-anchor picked devices' live budgets to this (raw)
    /// probe: same device ids, fresh live-free. Routing picks on
    /// the liability-capped view; the reserve re-anchors so the
    /// availability check never double-charges the cap. Devices
    /// missing here keep the pick's budget (defensive — same
    /// probe derivation makes that unreachable).
    pub fn reanchor_picks(&self, picks: &[DevicePick]) -> Vec<DevicePick> {
        picks
            .iter()
            .map(|pick| {
                let live = match &pick.device_id {
                    DeviceId::Shared => self.vram_free_mb.or(self.vram_mb),
                    id => self
                        .cuda_devices
                        .iter()
                        .chain(&self.rocm_devices)
                        .find(|sample| &sample.id == id)
                        .map(|sample| sample.free_mb.unwrap_or(sample.total_mb)),
                };
                DevicePick {
                    device_id: pick.device_id.clone(),
                    total_mb: pick.total_mb,
                    live_free_mb: live.unwrap_or(pick.live_free_mb),
                }
            })
            .collect()
    }

    /// Scalar capacity for peer advertisement: the biggest
    /// single-device total when devices are sensed (a bare
    /// `vram-N` hint must fit ONE device), else the aggregate
    /// for single-source hosts (Metal) or unknown.
    pub fn advertisable_vram_mb(&self) -> Option<u64> {
        self.cuda_devices
            .iter()
            .chain(&self.rocm_devices)
            .map(|sample| sample.total_mb)
            .max()
            .or(self.vram_mb)
    }

    /// Routing view net of live hold liabilities: each device
    /// free leg becomes `live - liability` for its own pinned
    /// device only — sibling cards stay completely available —
    /// and the aggregate nets the total liability. This is the
    /// exact reserve rule (`try_reserve_gpu_hold` checks the same
    /// difference), so route and reserve can never disagree;
    /// Metal keeps `total - owed` via its total-proxied live.
    /// Totals are capacity and stay untouched.
    pub fn with_committed_vram_holds(
        &self,
        liabilities: &std::collections::HashMap<DeviceId, u64>,
    ) -> Self {
        if liabilities.values().all(|liability| *liability == 0) {
            return self.clone();
        }
        let total: u64 = liabilities
            .values()
            .fold(0u64, |sum, liability| sum.saturating_add(*liability));
        let mut capped = self.clone();
        capped.vram_free_mb = Some(
            capped
                .vram_free_mb
                .unwrap_or(capped.vram_mb.unwrap_or(0))
                .saturating_sub(total),
        );
        for sample in capped
            .cuda_devices
            .iter_mut()
            .chain(capped.rocm_devices.iter_mut())
        {
            let owed = liabilities.get(&sample.id).copied().unwrap_or(0);
            sample.free_mb = Some(
                sample
                    .free_mb
                    .unwrap_or(sample.total_mb)
                    .saturating_sub(owed),
            );
        }
        capped
    }
}

/// Detect host capabilities now (sensing + token presence).
/// Exactly one probe pass per platform: a single sysfs walk
/// (+ NVML whenever DRM claims `cuda` or no AMD sample exists)
/// on Linux, one NVML load on Windows, one Metal query on macOS.
pub fn detect_host_capabilities() -> HostCapabilities {
    let mut caps = detect_sample_and_tokens();
    if kvm_present() {
        caps.capabilities.push("kvm".to_string());
    }
    caps
}

/// KVM-only capability probe: just the `kvm` token when
/// `/dev/kvm` opens, never touching GPU drivers (NVML/Metal
/// stay unloaded for KVM-only jobs).
pub fn detect_kvm_capability() -> HostCapabilities {
    HostCapabilities {
        capabilities: if kvm_present() {
            vec!["kvm".to_string()]
        } else {
            Vec::new()
        },
        ..HostCapabilities::default()
    }
}

/// Deadline for one bounded probe: slow drivers degrade to
/// unknown instead of wedging queue polling.
pub const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Shared probe-concurrency gate (two slots for the daemon's
/// coordinator + donor probers; tests inject their own).
static PROBE_SEMAPHORE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::OnceLock::new();

/// Clone the shared probe-concurrency gate.
pub fn probe_semaphore() -> std::sync::Arc<tokio::sync::Semaphore> {
    std::sync::Arc::clone(
        PROBE_SEMAPHORE.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(2))),
    )
}

/// Detect host capabilities with bounded concurrency and a
/// deadline: saturation, timeout, and probe panics all degrade
/// to unknown capabilities (GPU jobs fail closed downstream;
/// CPU jobs never notice) instead of wedging the caller.
pub async fn detect_host_capabilities_bounded(
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
) -> HostCapabilities {
    detect_host_capabilities_bounded_with_timeout(semaphore, PROBE_TIMEOUT).await
}

/// Deadline-parameterized probe for budgeted callers (donor
/// admission splits one budget across settle + probe).
pub async fn detect_host_capabilities_bounded_with_timeout(
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
) -> HostCapabilities {
    run_bounded_blocking(semaphore, timeout, detect_host_capabilities)
        .await
        .unwrap_or_default()
}

/// Bounded blocking work over an injected closure: saturation,
/// timeout, spawn failure, and panics all degrade to `None`
/// instead of wedging the caller (tests pin each arm with canned
/// closures; production passes sensing and measurement, adapting
/// with `unwrap_or_default` or reset-on-missing as appropriate).
async fn run_bounded_blocking<T: Send + 'static>(
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
    task: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    // Non-blocking acquire: a saturated gate degrades to missing
    // instead of queueing behind stuck drivers.
    let permit = match semaphore.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return None,
    };
    // The owned permit moves into a DETACHED os thread (never
    // the blocking pool): blocking work that hangs past the
    // deadline keeps its slot until the thread dies, so stuck
    // tasks can never pile past the gate — and runtime shutdown
    // never waits on them.
    let (tx, rx) = tokio::sync::oneshot::channel();
    if std::thread::Builder::new()
        .name("vram-probe".to_string())
        .spawn(move || {
            let _permit = permit;
            let _ = tx.send(task());
        })
        .is_err()
    {
        return None;
    }
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(value)) => Some(value),
        _ => None,
    }
}

/// Combined sample + token probe (single pass; see above).
fn detect_sample_and_tokens() -> HostCapabilities {
    #[cfg(target_os = "linux")]
    {
        let (drm, tokens) = probe_linux_drm(Path::new("/sys/class/drm"));
        let nvml = if want_nvml(&tokens, &drm.rocm_devices) {
            sense_nvml_devices()
        } else {
            Vec::new()
        };
        let (aggregate, cuda_devices, tokens) = apply_nvml_fallback(drm.aggregate, tokens, nvml);
        HostCapabilities {
            vram_mb: aggregate.as_ref().map(|sample| sample.total_mb),
            vram_free_mb: aggregate.as_ref().and_then(|sample| sample.free_mb),
            cuda_devices,
            rocm_devices: drm.rocm_devices,
            rocm_ordinals: drm.ordinals,
            capabilities: tokens,
        }
    }
    #[cfg(windows)]
    {
        let cuda_devices = sense_nvml_devices();
        if cuda_devices.is_empty() {
            HostCapabilities::default()
        } else {
            let aggregate = sum_device_samples(&cuda_devices);
            HostCapabilities {
                vram_mb: aggregate.as_ref().map(|sample| sample.total_mb),
                vram_free_mb: aggregate.as_ref().and_then(|sample| sample.free_mb),
                cuda_devices,
                rocm_devices: Vec::new(),
                rocm_ordinals: Vec::new(),
                capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        match sense_vram_metal() {
            Some(sample) => HostCapabilities {
                vram_mb: Some(sample.total_mb),
                vram_free_mb: sample.free_mb,
                cuda_devices: Vec::new(),
                rocm_devices: Vec::new(),
                rocm_ordinals: Vec::new(),
                capabilities: vec!["gpu".to_string(), "metal".to_string()],
            },
            None => HostCapabilities::default(),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        HostCapabilities::default()
    }
}

/// True when `/dev/kvm` opens read/write (nested-virt capable).
fn kvm_present() -> bool {
    #[cfg(unix)]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Read one sysfs u64 file (bytes), tolerating whitespace.
#[cfg(target_os = "linux")]
fn read_sysfs_u64(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

/// Sum VRAM across `card*` DRM devices under a sysfs root
/// (`/sys/class/drm` in production; fake roots in tests).
#[cfg(target_os = "linux")]
fn sense_vram_under(root: &Path) -> Option<VramSample> {
    probe_linux_drm(root).0.aggregate
}

/// Sysfs DRM sensing: host aggregate plus per-device
/// non-NVIDIA samples. `nvidia_drm` exposes driver links without
/// `mem_info_vram_*` files, so on real hardware every meminfo
/// card is an AMD device and NVIDIA memory arrives via NVML only.
#[cfg(target_os = "linux")]
struct DrmSamples {
    aggregate: Option<VramSample>,
    rocm_devices: Vec<VramSample>,
    ordinals: Vec<String>,
}

/// Walk DRM devices once, returning (VRAM samples, vendor
/// tokens): per-card meminfo samples plus the `nvidia`/`amdgpu`
/// driver links (any card implies `gpu`). Half-present cards
/// skip; zero valid cards reads `None`/empty.
#[cfg(target_os = "linux")]
fn probe_linux_drm(root: &Path) -> (DrmSamples, Vec<String>) {
    let mut total = 0u64;
    let mut used = 0u64;
    let mut cards = 0u32;
    let mut rocm_devices = Vec::new();
    let mut ordinals = Vec::new();
    let mut saw_card = false;
    let mut saw_nvidia = false;
    let mut saw_amdgpu = false;
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !name.starts_with("card") || name.contains('-') {
                continue;
            }
            saw_card = true;
            let device = entry.path().join("device");
            let driver = std::fs::read_link(device.join("driver"))
                .ok()
                .and_then(|link| {
                    link.file_name()
                        .and_then(|n| n.to_str().map(str::to_string))
                });
            match driver.as_deref() {
                Some("nvidia") => saw_nvidia = true,
                Some("amdgpu") => {
                    saw_amdgpu = true;
                    // The ROCr ordinal table: EVERY amdgpu card,
                    // readable or not (an unreadable card still owns
                    // its ordinal slot in the ROCr device order).
                    ordinals.push(name.clone());
                }
                _ => {}
            }
            if let (Some(total_b), Some(used_b)) = (
                read_sysfs_u64(&device.join("mem_info_vram_total")),
                read_sysfs_u64(&device.join("mem_info_vram_used")),
            ) {
                total = total.saturating_add(total_b);
                used = used.saturating_add(used_b);
                cards += 1;
                // Meminfo files are the amdgpu ABI: attribute to
                // rocm unless the card positively identifies as
                // NVIDIA (a missing/unreadable link is not evidence
                // of NVIDIA — it stays in the rocm slice).
                if driver.as_deref() != Some("nvidia") {
                    // Readable but not amdgpu-labelled: the sample
                    // exists, so the ordinal must too — the table
                    // stays a superset of the samples. (Readable
                    // amdgpu cards pushed in the driver arm above.)
                    if driver.as_deref() != Some("amdgpu") {
                        ordinals.push(name.clone());
                    }
                    rocm_devices.push(VramSample {
                        id: DeviceId::Rocm(name.clone()),
                        total_mb: total_b / 1024 / 1024,
                        free_mb: Some(total_b.saturating_sub(used_b) / 1024 / 1024),
                    });
                }
            }
        }
    }
    // Deterministic ROCm ordinals: numeric card index first
    // (card2 before card10), name tiebreak for exotic links —
    // directory walk order is arbitrary and must never leak
    // into placement.
    rocm_devices.sort_by_key(|sample| drm_card_sort_key(&sample.id));
    // The ordinal table sorts by the same key so ROCr device
    // order and per-device samples can never disagree.
    ordinals.sort_by_key(|name| drm_card_name_sort_key(name));
    let mut tokens = Vec::new();
    if saw_card {
        tokens.push("gpu".to_string());
    }
    if saw_nvidia {
        tokens.push("cuda".to_string());
    }
    if saw_amdgpu {
        tokens.push("rocm".to_string());
    }
    let aggregate = (cards > 0 && total > 0).then(|| VramSample {
        id: DeviceId::Shared,
        total_mb: total / 1024 / 1024,
        free_mb: Some(total.saturating_sub(used) / 1024 / 1024),
    });
    (
        DrmSamples {
            aggregate,
            rocm_devices,
            ordinals,
        },
        tokens,
    )
}

/// Deterministic DRM card sort key: numeric `card<N>` index
/// first, full name tiebreak (exotic links sort last, stably).
/// Pure so ordinal stability unit-tests without hardware.
#[cfg(any(target_os = "linux", test))]
fn drm_card_sort_key(id: &DeviceId) -> (u32, String) {
    let name = match id {
        DeviceId::Rocm(card) => card.clone(),
        _ => String::new(),
    };
    drm_card_name_sort_key(&name)
}

/// Name-level half of [`drm_card_sort_key`]: shared by the
/// per-device sample sort and the ROCr ordinal table so the two
/// orders can never drift apart. Unconditional: ordinal fallback
/// placement runs on every platform.
fn drm_card_name_sort_key(name: &str) -> (u32, String) {
    let index = name
        .strip_prefix("card")
        .and_then(|rest| rest.parse::<u32>().ok())
        .unwrap_or(u32::MAX);
    (index, name.to_string())
}

/// NVML runs whenever DRM claims `cuda` (NVIDIA memory is
/// NVML-only, even beside AMD cards) or no non-NVIDIA sysfs
/// card exists (headless/`nvidia_drm`-only setups where NVML is
/// the sole source). Pure so the matrix unit-tests without a
/// driver.
#[cfg(target_os = "linux")]
fn want_nvml(tokens: &[String], rocm_devices: &[VramSample]) -> bool {
    tokens.iter().any(|token| token == "cuda") || rocm_devices.is_empty()
}

/// Vendor tokens from DRM driver links (delegates to the
/// single-pass walker; tests pin it directly).
#[cfg(all(target_os = "linux", test))]
fn detect_linux_tokens(root: &Path) -> Vec<String> {
    probe_linux_drm(root).1
}

/// Fold NVML per-device samples into sysfs results: the
/// aggregate sums both sources, `cuda` devices come from NVML
/// alone, and on headless NVIDIA setups without DRM card nodes
/// NVML vouches `gpu` + `cuda`. Pure over values so the matrix
/// unit-tests without a driver.
#[cfg(target_os = "linux")]
fn apply_nvml_fallback(
    drm: Option<VramSample>,
    mut tokens: Vec<String>,
    nvml: Vec<VramSample>,
) -> (Option<VramSample>, Vec<VramSample>, Vec<String>) {
    if nvml.is_empty() {
        return (drm, Vec::new(), tokens);
    }
    if !tokens.iter().any(|t| t == "gpu") {
        tokens.push("gpu".to_string());
    }
    if !tokens.iter().any(|t| t == "cuda") {
        tokens.push("cuda".to_string());
    }
    (sum_samples(drm, sum_device_samples(&nvml)), nvml, tokens)
}

/// Elementwise saturating sum of two vendor samples (unknown-free
/// sides proxy their total, as elsewhere).
#[cfg(target_os = "linux")]
fn sum_samples(a: Option<VramSample>, b: Option<VramSample>) -> Option<VramSample> {
    match (a, b) {
        (None, None) => None,
        (Some(sample), None) | (None, Some(sample)) => Some(sample),
        (Some(x), Some(y)) => Some(VramSample {
            id: DeviceId::Shared,
            total_mb: x.total_mb.saturating_add(y.total_mb),
            free_mb: Some(
                x.free_mb
                    .unwrap_or(x.total_mb)
                    .saturating_add(y.free_mb.unwrap_or(y.total_mb)),
            ),
        }),
    }
}

/// Minimal NVML v1 ABI (stable for a decade; hand-declared so no
/// new dependency is needed). All entry points return 0 on success.
#[cfg(any(target_os = "linux", windows))]
#[repr(C)]
struct NvmlMemory {
    total: u64,
    free: u64,
    _used: u64,
}

#[cfg(any(target_os = "linux", windows))]
struct Nvml {
    init: unsafe extern "C" fn() -> i32,
    device_get_handle: unsafe extern "C" fn(u32, *mut *mut std::ffi::c_void) -> i32,
    memory_info: unsafe extern "C" fn(*mut std::ffi::c_void, *mut NvmlMemory) -> i32,
    shutdown: unsafe extern "C" fn() -> i32,
    handle: *mut std::ffi::c_void,
}

// dlopen handles are opaque tokens closed exactly once in `Drop`.
#[cfg(any(target_os = "linux", windows))]
unsafe impl Send for Nvml {}

#[cfg(any(target_os = "linux", windows))]
impl Drop for Nvml {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        // SAFETY: handle came from a successful `dlopen`.
        unsafe {
            libc::dlclose(self.handle);
        }
        // Windows: deliberately no unload — windows-sys 0.61
        // exposes no plain `FreeLibrary` (only the thread-exiting
        // variant), and pinning one vendor DLL for process lifetime
        // is benign.
        #[cfg(windows)]
        let _ = self.handle;
    }
}

/// Cached NVML library address (Windows only): the module
/// pins once and stays resident (no plain `FreeLibrary` in
/// windows-sys 0.61 to release it with); load failures retry per
/// probe so a late-installed driver is picked up.
#[cfg(windows)]
static NVML_LIB: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Load (or reuse) the NVML vendor library on Windows.
#[cfg(windows)]
fn nvml_handle() -> Option<*mut std::ffi::c_void> {
    if let Some(addr) = NVML_LIB.get() {
        return Some(*addr as *mut std::ffi::c_void);
    }
    // SAFETY: NUL-terminated wide name; handle null-checked below.
    // System32-only search: plain `LoadLibraryW` falls back to the
    // process CWD on misses, which would DLL-hijack telemetry
    // probes run from untrusted checkouts (`runner doctor`).
    let handle = unsafe {
        use windows_sys::Win32::System::LibraryLoader::{
            LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        let name: Vec<u16> = "nvml.dll\0".encode_utf16().collect();
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if handle.is_null() {
        return None;
    }
    let _ = NVML_LIB.set(handle as usize);
    Some(handle)
}

/// Resolve one NVML symbol from a loaded library handle
/// (`None` when missing — older drivers fail open per symbol).
#[cfg(any(target_os = "linux", windows))]
fn nvml_symbol(lib: *mut std::ffi::c_void, name: &[u8]) -> Option<*mut std::ffi::c_void> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: NUL-terminated name; result null-checked.
        unsafe {
            let cname = std::ffi::CString::new(name).ok()?;
            let ptr = libc::dlsym(lib, cname.as_ptr());
            if ptr.is_null() {
                return None;
            }
            Some(ptr)
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
        let mut cname = name.to_vec();
        cname.push(0);
        // SAFETY: NUL-terminated name; `FARPROC` is `Option<fn>`.
        unsafe { GetProcAddress(lib, cname.as_ptr()).map(|f| f as *mut std::ffi::c_void) }
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Nvml {
    /// Load the vendor library and resolve the four entry points
    /// (`None` when absent — the common fail-open path).
    fn load() -> Option<Self> {
        #[cfg(target_os = "linux")]
        // SAFETY: NUL-terminated name; handle null-checked below.
        let handle = unsafe {
            libc::dlopen(
                c"libnvidia-ml.so.1".as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            )
        };
        #[cfg(target_os = "linux")]
        if handle.is_null() {
            return None;
        }
        #[cfg(windows)]
        let handle = nvml_handle()?;
        // SAFETY: each symbol is null-checked before transmuting to
        // its exact C signature; a short table fails the load.
        unsafe {
            let sym = |name: &[u8]| nvml_symbol(handle, name);
            let init = sym(b"nvmlInit")?;
            let device_get_handle = sym(b"nvmlDeviceGetHandleByIndex")?;
            let memory_info = sym(b"nvmlDeviceGetMemoryInfo")?;
            let shutdown = sym(b"nvmlShutdown")?;
            Some(Self {
                init: std::mem::transmute::<*mut std::ffi::c_void, unsafe extern "C" fn() -> i32>(
                    init,
                ),
                device_get_handle: std::mem::transmute::<
                    *mut std::ffi::c_void,
                    unsafe extern "C" fn(u32, *mut *mut std::ffi::c_void) -> i32,
                >(device_get_handle),
                memory_info: std::mem::transmute::<
                    *mut std::ffi::c_void,
                    unsafe extern "C" fn(*mut std::ffi::c_void, *mut NvmlMemory) -> i32,
                >(memory_info),
                shutdown: std::mem::transmute::<*mut std::ffi::c_void, unsafe extern "C" fn() -> i32>(
                    shutdown,
                ),
                handle,
            })
        }
    }
}

/// Run `f` bracketed by NVML init/shutdown (init failure fails the
/// whole probe — a half-initialized library answers nothing).
#[cfg(any(target_os = "linux", windows))]
fn with_nvml<T>(f: impl FnOnce(&Nvml) -> Option<T>) -> Option<T> {
    let nvml = Nvml::load()?;
    // SAFETY: freshly loaded library; init/shutdown bracket use.
    if unsafe { (nvml.init)() } != 0 {
        return None;
    }
    let out = f(&nvml);
    unsafe {
        (nvml.shutdown)();
    }
    out
}

/// Sum memory across NVML devices 0..64 (first failure ends the
/// walk — indices are dense from zero on real drivers).
#[cfg(any(target_os = "linux", windows))]
fn sense_vram_nvml() -> Option<VramSample> {
    sum_device_samples(&sense_nvml_devices())
}

/// Parse one `nvmlDeviceGetComputeRunningProcesses` result
/// buffer: `stride`-byte entries of pid (`u32` at 0) + used
/// memory (`u64` at 8), returning `(pid, used_mb)`. WDDM reports
/// `u64::MAX` where per-process accounting is unavailable —
/// those entries are unmeasurable and skip. Trailing partial
/// entries never panic.
#[cfg(any(target_os = "linux", windows, test))]
fn parse_nvml_process_entries(buf: &[u8], stride: usize) -> Vec<(u32, u64)> {
    if stride < 16 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for chunk in buf.chunks_exact(stride) {
        let pid = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let used = u64::from_le_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        ]);
        if used == u64::MAX {
            continue;
        }
        out.push((pid, used / 1024 / 1024));
    }
    out
}

/// NVML success return (all entry points return 0 on success).
#[cfg(any(target_os = "linux", windows))]
const NVML_SUCCESS: i32 = 0;
/// NVML short-buffer return: `count` holds the needed capacity.
#[cfg(any(target_os = "linux", windows))]
const NVML_INSUFFICIENT_SIZE: i32 = 7;

/// Process-table query preference: `_v2` at 24B first (so
/// transitional R535 `_v3` 32B builds never bite), then `_v3`
/// at 24B, then the unversioned 16B v1 symbol for ancient
/// drivers. Pure table so tests pin the order.
#[cfg(any(target_os = "linux", windows, test))]
fn nvml_process_query_order() -> [(&'static [u8], usize); 3] {
    [
        (b"nvmlDeviceGetComputeRunningProcesses_v2", 24),
        (b"nvmlDeviceGetComputeRunningProcesses_v3", 24),
        (b"nvmlDeviceGetComputeRunningProcesses", 16),
    ]
}

/// Per-process compute usage on one NVML device: `(pid,
/// used_mb)`. Resolves the preferred table symbol (v2, then v3,
/// then unversioned v1), queries into an 8-byte-aligned word
/// buffer, and parses at that symbol's stride; anything else
/// fails open to empty (credit 0).
#[cfg(any(target_os = "linux", windows))]
fn nvml_device_processes(nvml: &Nvml, device: *mut std::ffi::c_void) -> Vec<(u32, u64)> {
    type QueryFn = unsafe extern "C" fn(*mut std::ffi::c_void, *mut u32, *mut u8) -> i32;
    let resolved: Option<(QueryFn, usize)> =
        nvml_process_query_order()
            .into_iter()
            .find_map(|(name, stride)| {
                // SAFETY: null-checked symbol with the exact
                // list-query signature.
                nvml_symbol(nvml.handle, name).map(|sym| {
                    (
                        unsafe { std::mem::transmute::<*mut std::ffi::c_void, QueryFn>(sym) },
                        stride,
                    )
                })
            });
    let Some((query, stride)) = resolved else {
        return Vec::new();
    };
    let mut cap = 16u32;
    for _ in 0..3 {
        // Word buffer (8-byte aligned, matching record
        // alignment) sized for `cap` entries at stride.
        let mut buf = vec![0u64; cap as usize * stride / 8];
        let mut out = cap;
        // SAFETY: the byte view spans exactly the buffer.
        let bytes =
            unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, buf.len() * 8) };
        match unsafe { query(device, &mut out, bytes.as_mut_ptr()) } {
            NVML_SUCCESS => {
                let entries = (out as usize).min(cap as usize);
                return parse_nvml_process_entries(&bytes[..entries * stride], stride);
            }
            NVML_INSUFFICIENT_SIZE if out > cap => cap = out,
            _ => return Vec::new(),
        }
    }
    Vec::new()
}

/// Per-device compute-process tables across NVML indices
/// 0..64: `(device_index, [(pid, used_mb)])`. Devices that fail
/// end the walk (dense-from-zero, as in sensing).
#[cfg(any(target_os = "linux", windows))]
fn nvml_compute_processes_all() -> Vec<(u32, Vec<(u32, u64)>)> {
    with_nvml(|nvml| {
        let mut out = Vec::new();
        for index in 0..64u32 {
            let mut device = std::ptr::null_mut();
            // SAFETY: valid out-pointer; non-zero return ends input.
            if unsafe { (nvml.device_get_handle)(index, &mut device) } != 0 {
                break;
            }
            out.push((index, nvml_device_processes(nvml, device)));
        }
        if out.iter().all(|(_, procs)| procs.is_empty()) {
            return None;
        }
        Some(out)
    })
    .unwrap_or_default()
}

/// Parse one DRM fdinfo file into `(client_id, device_tag,
/// vram_kb)`: `drm-client-id` groups the context, `drm-pdev`
/// names the PCI device. Modern kernels emit `drm-resident-vram`
/// (`drm-memory-vram` is the legacy alias — preferred only when
/// resident is absent), and values may carry `KiB`, `MiB`, or
/// `GiB` (anything else skips). Files are per-open-fd with one
/// section each; incomplete sections yield nothing.
#[cfg(any(target_os = "linux", test))]
fn parse_fdinfo_entries(text: &str) -> Vec<(String, String, u64)> {
    fn kib(value: &str) -> Option<u64> {
        let mut parts = value.split_whitespace();
        let number: u64 = parts.next()?.parse().ok()?;
        let kb = match parts.next()? {
            "KiB" => number,
            "MiB" => number.checked_mul(1024)?,
            "GiB" => number.checked_mul(1024 * 1024)?,
            _ => return None,
        };
        if parts.next().is_some() {
            return None;
        }
        Some(kb)
    }
    let mut client: Option<&str> = None;
    let mut pdev: Option<&str> = None;
    let mut resident: Option<u64> = None;
    let mut legacy: Option<u64> = None;
    for line in text.lines() {
        let (key, value) = match line.split_once(':') {
            Some(pair) => pair,
            None => continue,
        };
        match key.trim() {
            "drm-client-id" => client = Some(value.trim()),
            "drm-pdev" => pdev = Some(value.trim()),
            "drm-resident-vram" => resident = kib(value).or(resident),
            "drm-memory-vram" => legacy = kib(value).or(legacy),
            _ => {}
        }
    }
    match (client, pdev, resident.or(legacy)) {
        (Some(client), Some(pdev), Some(kb)) => {
            vec![(client.to_string(), pdev.to_string(), kb)]
        }
        _ => Vec::new(),
    }
}

/// DRM card names with their PCI slot tags (`card0` →
/// `0000:c1:00.0`, from each card's `device/uevent`
/// `PCI_SLOT_NAME`), for matching fdinfo device tags to cards.
#[cfg(target_os = "linux")]
fn drm_card_pci_slots(sysfs_root: &std::path::Path) -> Vec<(String, String)> {
    let mut cards = Vec::new();
    let Ok(entries) = std::fs::read_dir(sysfs_root) else {
        return cards;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !name.starts_with("card") || name.contains('-') {
            continue;
        }
        let Ok(uevent) = std::fs::read_to_string(entry.path().join("device/uevent")) else {
            continue;
        };
        let Some(slot) = uevent.lines().find_map(|line| {
            line.strip_prefix("PCI_SLOT_NAME=")
                .map(|slot| slot.trim().to_ascii_lowercase())
        }) else {
            continue;
        };
        cards.push((name, slot));
    }
    cards
}

/// Per-card VRAM (MB) used by these PIDs, from
/// `/proc/<pid>/fdinfo/*`: entries match cards by PCI slot tag
/// and dedupe by `(client, card)` — a DRM fd inherited across
/// forked worker children shares its client id, so one context
/// counts once no matter how many PIDs hold it (each client's
/// max stands). Unreadable files (exited PIDs, foreign owners)
/// skip fail-open.
#[cfg(target_os = "linux")]
fn fdinfo_vram_for_pids(
    proc_root: &std::path::Path,
    cards: &[(String, String)],
    pids: &[u32],
) -> Vec<(DeviceId, u64)> {
    use std::collections::HashMap;
    // (client, card) -> max KiB observed.
    let mut seen: HashMap<(String, String), u64> = HashMap::new();
    for pid in pids {
        let Ok(fds) = std::fs::read_dir(proc_root.join(pid.to_string()).join("fdinfo")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(text) = std::fs::read_to_string(fd.path()) else {
                continue;
            };
            for (client, pdev, kb) in parse_fdinfo_entries(&text) {
                let pdev = pdev.to_ascii_lowercase();
                let Some((card, _)) = cards.iter().find(|(_, slot)| *slot == pdev) else {
                    continue;
                };
                let key = (client, card.clone());
                seen.entry(key)
                    .and_modify(|max| *max = (*max).max(kb))
                    .or_insert(kb);
            }
        }
    }
    let mut per_card: HashMap<String, u64> = HashMap::new();
    for ((_, card), kb) in seen {
        per_card
            .entry(card)
            .and_modify(|sum| *sum = sum.saturating_add(kb))
            .or_insert(kb);
    }
    per_card
        .into_iter()
        .map(|(card, kb)| (DeviceId::Rocm(card), kb / 1024))
        .filter(|(_, mb)| *mb > 0)
        .collect()
}

/// Parent->children links plus the live pid set, built once
/// per batch settle so N holds cost one `/proc` walk.
#[cfg(target_os = "linux")]
struct ProcTree {
    children: std::collections::HashMap<u32, Vec<u32>>,
    live: std::collections::HashSet<u32>,
}

/// Build the process tree snapshot (rootless — only link
/// structure is read). `stat` comms may contain spaces and
/// parens, so fields split after the LAST `)`.
#[cfg(target_os = "linux")]
fn proc_tree_under(proc_root: &std::path::Path) -> ProcTree {
    use std::collections::{HashMap, HashSet};
    let mut tree = ProcTree {
        children: HashMap::new(),
        live: HashSet::new(),
    };
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return tree;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        tree.live.insert(pid);
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(fields) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
            continue;
        };
        // Fields after `)`: state ppid pgrp session ...
        let Some(ppid) = fields
            .split_whitespace()
            .nth(1)
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        tree.children.entry(ppid).or_default().push(pid);
    }
    tree
}

/// PIDs in one process tree: `root` plus all transitive
/// children. Cycle-safe (visited set).
#[cfg(target_os = "linux")]
fn subtree_pids(tree: &ProcTree, root: u32) -> Vec<u32> {
    use std::collections::{HashSet, VecDeque};
    let mut out = vec![root];
    let mut seen = HashSet::from([root]);
    let mut queue = VecDeque::from([root]);
    while let Some(pid) = queue.pop_front() {
        if let Some(kids) = tree.children.get(&pid) {
            for kid in kids {
                if seen.insert(*kid) {
                    out.push(*kid);
                    queue.push_back(*kid);
                }
            }
        }
    }
    out
}

/// PIDs in one process tree under an injectable proc root.
#[cfg(all(target_os = "linux", test))]
fn descendant_pids_under(proc_root: &std::path::Path, root: u32) -> Vec<u32> {
    subtree_pids(&proc_tree_under(proc_root), root)
}

/// Attribute worker VRAM across many holds in ONE pass: a
/// single NVML dump, a single proc-tree build, then per-target
/// PID filtering. Returns `(id, Some(per-device MB))` for every
/// measurable target and `(id, None)` for dead/unreadable ones
/// (their holds reset to zero, then release); only Metal has no
/// targets at all. Absent-from-batch holds (gate saturation,
/// timeout) stay untouched — conservative by construction.
pub fn measure_holds_attributed(targets: &[HoldMeasureTarget]) -> Vec<SettledEntry> {
    #[cfg(target_os = "linux")]
    {
        use std::collections::HashMap;
        if targets.is_empty() {
            return Vec::new();
        }
        let tree = proc_tree_under(std::path::Path::new("/proc"));
        let tables = nvml_compute_processes_all();
        let cards = drm_card_pci_slots(std::path::Path::new("/sys/class/drm"));
        let proc = std::path::Path::new("/proc");
        targets
            .iter()
            .map(|target| {
                let root = target.sinks.pid.load(std::sync::atomic::Ordering::Relaxed);
                // Dead roots measure None (their holds reset to
                // zero, then release). Racy by nature — a pid
                // recycled in the microsecond window could
                // misattribute once, bounded to one device's
                // headroom.
                if root == 0 || !tree.live.contains(&root) {
                    return (target.id, None);
                }
                let pids = subtree_pids(&tree, root);
                let mut out: HashMap<DeviceId, u64> = HashMap::new();
                for (index, procs) in &tables {
                    let mb = procs
                        .iter()
                        .filter(|(pid, _)| pids.contains(pid))
                        .map(|(_, mb)| *mb)
                        .fold(0u64, u64::saturating_add);
                    if mb > 0 {
                        out.insert(DeviceId::Cuda(*index), mb);
                    }
                }
                for (id, mb) in fdinfo_vram_for_pids(proc, &cards, &pids) {
                    out.entry(id)
                        .and_modify(|sum| *sum = sum.saturating_add(mb))
                        .or_insert(mb);
                }
                (target.id, Some(out))
            })
            .collect()
    }
    #[cfg(windows)]
    {
        use std::collections::HashMap;
        if targets.is_empty() {
            return Vec::new();
        }
        let tables = nvml_compute_processes_all();
        targets
            .iter()
            .filter_map(|target| {
                // Clone the object out of the lock so it stays
                // alive across the query even if supervision
                // releases it concurrently.
                let job = target
                    .sinks
                    .job_object
                    .lock()
                    .ok()
                    .and_then(|slot| slot.clone())?;
                // No pids means exited-or-unreadable: reset the
                // hold (a live worker always has its own process).
                let pids = job.process_ids();
                if pids.is_empty() {
                    return Some((target.id, None));
                }
                let mut out: HashMap<DeviceId, u64> = HashMap::new();
                for (index, procs) in &tables {
                    let mb = procs
                        .iter()
                        .filter(|(pid, _)| pids.contains(pid))
                        .map(|(_, mb)| *mb)
                        .fold(0u64, u64::saturating_add);
                    if mb > 0 {
                        out.insert(DeviceId::Cuda(*index), mb);
                    }
                }
                Some((target.id, Some(out)))
            })
            .collect()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = targets;
        Vec::new()
    }
}

/// Settle measurements behind the shared probe gate: one
/// detached batch scan with the probe deadline. Saturation,
/// timeout, and panics yield no measurements (holds keep full
/// liability — the safe direction), and empty input skips the
/// gate entirely.
pub async fn measure_holds_bounded(
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    targets: Vec<HoldMeasureTarget>,
) -> Option<Vec<SettledEntry>> {
    measure_holds_bounded_with_timeout(semaphore, targets, PROBE_TIMEOUT).await
}

/// Deadline-parameterized hold measurement for budgeted
/// callers (donor admission splits one budget across settle +
/// probe); empty input skips the gate entirely. Each entry is
/// `Some` (fresh observation) or `None` (dead/unreadable
/// worker: the hold resets to zero, then releases).
pub async fn measure_holds_bounded_with_timeout(
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    targets: Vec<HoldMeasureTarget>,
    timeout: std::time::Duration,
) -> Option<Vec<SettledEntry>> {
    if targets.is_empty() {
        return Some(Vec::new());
    }
    run_bounded_blocking(semaphore, timeout, move || {
        measure_holds_attributed(&targets)
    })
    .await
}

/// One sample per NVML device 0..64 in index order (first
/// failure ends the walk — indices are dense from zero on real
/// drivers). Zero-total entries are bogus readings and skip.
#[cfg(any(target_os = "linux", windows))]
fn sense_nvml_devices() -> Vec<VramSample> {
    with_nvml(|nvml| {
        let mut devices = Vec::new();
        for index in 0..64u32 {
            let mut handle = std::ptr::null_mut();
            // SAFETY: valid out-pointer; non-zero return ends input.
            if unsafe { (nvml.device_get_handle)(index, &mut handle) } != 0 {
                break;
            }
            let mut info = NvmlMemory {
                total: 0,
                free: 0,
                _used: 0,
            };
            if unsafe { (nvml.memory_info)(handle, &mut info) } != 0 {
                break;
            }
            let total_mb = info.total / 1024 / 1024;
            if total_mb == 0 {
                continue;
            }
            devices.push(VramSample {
                id: DeviceId::Cuda(index),
                total_mb,
                free_mb: Some(info.free / 1024 / 1024),
            });
        }
        if devices.is_empty() {
            return None;
        }
        Some(devices)
    })
    .unwrap_or_default()
}

/// Query the default Metal device's working set in bytes
/// (`recommendedMaxWorkingSetSize`, `currentAllocatedSize`) via
/// dlopened Metal + libobjc. Any miss fails open to `None`
/// (headless VMs, stripped frameworks).
#[cfg(target_os = "macos")]
fn metal_working_set() -> Option<(u64, u64)> {
    // SAFETY: every handle/pointer is null-checked before use;
    // `objc_msgSend` fixed-arity calls returning `u64` match the
    // arm64/x86-64 ABI for NSUInteger-returning methods.
    unsafe {
        let metal = libc::dlopen(
            c"/System/Library/Frameworks/Metal.framework/Metal".as_ptr(),
            libc::RTLD_NOW,
        );
        if metal.is_null() {
            return None;
        }
        let objc = libc::dlopen(c"/usr/lib/libobjc.dylib".as_ptr(), libc::RTLD_NOW);
        if objc.is_null() {
            libc::dlclose(metal);
            return None;
        }
        let create_ptr = libc::dlsym(metal, c"MTLCreateSystemDefaultDevice".as_ptr());
        let msg_ptr = libc::dlsym(objc, c"objc_msgSend".as_ptr());
        let sel_ptr = libc::dlsym(objc, c"sel_registerName".as_ptr());
        // Null entry points fail open (never transmuted, never called).
        if create_ptr.is_null() || msg_ptr.is_null() || sel_ptr.is_null() {
            libc::dlclose(objc);
            libc::dlclose(metal);
            return None;
        }
        let create: unsafe extern "C" fn() -> *mut std::ffi::c_void =
            std::mem::transmute(create_ptr);
        let msg_send: unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> u64 =
            std::mem::transmute(msg_ptr);
        let sel_register: unsafe extern "C" fn(*const std::ffi::c_char) -> *mut std::ffi::c_void =
            std::mem::transmute(sel_ptr);
        let device = create();
        if device.is_null() {
            libc::dlclose(objc);
            libc::dlclose(metal);
            return None;
        }
        let total = msg_send(
            device,
            sel_register(c"recommendedMaxWorkingSetSize".as_ptr()),
        );
        let allocated = msg_send(device, sel_register(c"currentAllocatedSize".as_ptr()));
        // The default device arrives retained (+1): release it so a
        // 60s poll loop does not leak one MTLDevice per tick. The
        // release call uses its own void-typed pointer (never the
        // u64 getter pointer — mismatched return typing is UB).
        let release: unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) =
            std::mem::transmute(msg_ptr);
        release(device, sel_register(c"release".as_ptr()));
        libc::dlclose(objc);
        libc::dlclose(metal);
        if total == 0 {
            return None;
        }
        Some((total, allocated))
    }
}

/// Metal VRAM sample in megabytes (fail-open `None`).
#[cfg(target_os = "macos")]
fn sense_vram_metal() -> Option<VramSample> {
    let (total, _allocated) = metal_working_set()?;
    // `currentAllocatedSize` is this process's footprint, NOT
    // host-wide free: report totals honestly as unknown-free so
    // gating uses the total proxy instead of a lie.
    Some(VramSample {
        id: DeviceId::Shared,
        total_mb: total / 1024 / 1024,
        free_mb: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build one fake DRM card with meminfo + driver link.
    #[cfg(target_os = "linux")]
    fn fake_card(root: &Path, name: &str, total: u64, used: u64, driver: Option<&str>) {
        let device = root.join(name).join("device");
        std::fs::create_dir_all(&device).unwrap();
        std::fs::write(device.join("mem_info_vram_total"), format!("{total}\n")).unwrap();
        std::fs::write(device.join("mem_info_vram_used"), format!("{used}\n")).unwrap();
        if let Some(driver) = driver {
            std::os::unix::fs::symlink(
                format!("/sys/bus/pci/drivers/{driver}"),
                device.join("driver"),
            )
            .unwrap();
        }
    }

    /// Build one fake DRM card exposing only its driver link (as
    /// `nvidia_drm` does: no `mem_info_vram_*` files).
    #[cfg(target_os = "linux")]
    fn fake_card_link_only(root: &Path, name: &str, driver: &str) {
        let device = root.join(name).join("device");
        std::fs::create_dir_all(&device).unwrap();
        std::os::unix::fs::symlink(
            format!("/sys/bus/pci/drivers/{driver}"),
            device.join("driver"),
        )
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sysfs_sums_vram_across_cards() {
        let dir = crate::test_support::TempDir::new("vram").unwrap();
        // 8GiB card (2GiB used) + 4GiB card (1GiB used); render
        // nodes and non-card entries never count.
        fake_card(dir.path(), "card0", 8 << 30, 2 << 30, Some("nvidia"));
        fake_card(dir.path(), "card1", 4 << 30, 1 << 30, Some("amdgpu"));
        std::fs::create_dir_all(dir.path().join("renderD128")).unwrap();
        std::fs::write(dir.path().join("version"), b"1\n").unwrap();
        assert_eq!(
            sense_vram_under(dir.path()),
            Some(VramSample {
                id: DeviceId::Shared,
                total_mb: 12288,
                free_mb: Some(9216),
            })
        );
        assert_eq!(
            detect_linux_tokens(dir.path()),
            vec!["gpu".to_string(), "cuda".to_string(), "rocm".to_string()]
        );
        // Vendor split: the aggregate sums both cards, but only
        // the non-NVIDIA card feeds a per-device rocm sample.
        let (drm, _) = probe_linux_drm(dir.path());
        assert_eq!(
            drm.rocm_devices,
            vec![VramSample {
                id: DeviceId::Rocm("card1".to_string()),
                total_mb: 4096,
                free_mb: Some(3072),
            }]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ordinals_include_unreadable_amdgpu_cards_sorted() {
        let dir = crate::test_support::TempDir::new("vram-ordinals").unwrap();
        // card0: amdgpu link but no meminfo (unreadable); card1:
        // NVIDIA link-only; card2/card10: readable amdgpu; card3:
        // readable meminfo with no driver link at all.
        fake_card_link_only(dir.path(), "card0", "amdgpu");
        fake_card_link_only(dir.path(), "card1", "nvidia");
        fake_card(dir.path(), "card2", 8 << 30, 0, Some("amdgpu"));
        fake_card(dir.path(), "card3", 4 << 30, 0, None);
        fake_card(dir.path(), "card10", 8 << 30, 0, Some("amdgpu"));
        let (drm, _) = probe_linux_drm(dir.path());
        // Only readable cards feed samples...
        assert_eq!(drm.rocm_devices.len(), 3);
        // ...but EVERY amdgpu card owns an ordinal slot, in
        // numeric card order (card2 before card10) — and the
        // table stays a superset of the samples (card3's
        // linkless sample still owns its slot).
        assert_eq!(
            drm.ordinals,
            vec![
                "card0".to_string(),
                "card2".to_string(),
                "card3".to_string(),
                "card10".to_string()
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mixed_gpu_attributes_vram_per_vendor() {
        use crate::mesh::peer::parse_job_requirements;
        let dir = crate::test_support::TempDir::new("vram-mixed").unwrap();
        // 24GiB AMD card (4GiB used) + NVIDIA card exposing only
        // its driver link, as nvidia_drm does on real hardware.
        fake_card(dir.path(), "card0", 24 << 30, 4 << 30, Some("amdgpu"));
        fake_card_link_only(dir.path(), "card1", "nvidia");
        let (drm, tokens) = probe_linux_drm(dir.path());
        assert_eq!(
            tokens,
            vec!["gpu".to_string(), "cuda".to_string(), "rocm".to_string()]
        );
        let amd = VramSample {
            id: DeviceId::Rocm("card0".to_string()),
            total_mb: 24576,
            free_mb: Some(20480),
        };
        assert_eq!(
            drm.aggregate,
            Some(VramSample {
                id: DeviceId::Shared,
                total_mb: 24576,
                free_mb: Some(20480),
            })
        );
        assert_eq!(drm.rocm_devices, vec![amd]);
        // cuda claimed beside an AMD card: NVML still runs (its
        // memory is NVML-only).
        assert!(want_nvml(&tokens, &drm.rocm_devices));
        // 8GiB NVIDIA board behind NVML.
        let nvml = vec![VramSample {
            id: DeviceId::Cuda(0),
            total_mb: 8192,
            free_mb: Some(8192),
        }];
        let (aggregate, cuda_devices, tokens) =
            apply_nvml_fallback(drm.aggregate, tokens, nvml.clone());
        let caps = HostCapabilities {
            vram_mb: aggregate.as_ref().map(|sample| sample.total_mb),
            vram_free_mb: aggregate.as_ref().and_then(|sample| sample.free_mb),
            cuda_devices,
            rocm_devices: drm.rocm_devices,
            rocm_ordinals: drm.ordinals.clone(),
            capabilities: tokens,
        };
        assert_eq!(caps.cuda_devices, nvml);
        assert_eq!(caps.vram_mb, Some(32768));
        assert_eq!(caps.advertisable_vram_mb(), Some(24576));
        // Routing consequences: AMD memory never authorizes cuda.
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let cuda_big = parse_job_requirements(&labels(&["cuda", "vram-16gb"])).unwrap();
        let rocm_big = parse_job_requirements(&labels(&["rocm", "vram-16gb"])).unwrap();
        assert!(!cuda_big.satisfied_by(&caps));
        assert!(rocm_big.satisfied_by(&caps));
        // Bare gpu authorizes against the biggest single vendor,
        // not the 32GB cross-vendor sum.
        let bare_fits = parse_job_requirements(&labels(&["gpu", "vram-16gb"])).unwrap();
        let bare_big = parse_job_requirements(&labels(&["gpu", "vram-30gb"])).unwrap();
        assert!(bare_fits.satisfied_by(&caps));
        assert!(!bare_big.satisfied_by(&caps));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn nvml_runs_for_cuda_or_missing_amd_sample() {
        let rocm = || {
            vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                free_mb: Some(20480),
            }]
        };
        let cuda_tokens = vec!["gpu".to_string(), "cuda".to_string()];
        let amd_tokens = vec!["gpu".to_string(), "rocm".to_string()];
        // cuda claimed beside AMD cards: NVML runs (NVIDIA
        // memory is NVML-only).
        assert!(want_nvml(&cuda_tokens, &rocm()));
        // Pure AMD cards: NVML stays unloaded.
        assert!(!want_nvml(&amd_tokens, &rocm()));
        // No sysfs card at all: NVML is the sole source.
        assert!(want_nvml(&amd_tokens, &[]));
        assert!(want_nvml(&Vec::new(), &[]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sysfs_absent_or_malformed_fails_open() {
        let dir = crate::test_support::TempDir::new("vram-empty").unwrap();
        assert_eq!(sense_vram_under(dir.path()), None);
        assert!(detect_linux_tokens(dir.path()).is_empty());
        // Half-present card (total without used) reads as absent.
        let device = dir.path().join("card0/device");
        std::fs::create_dir_all(&device).unwrap();
        std::fs::write(device.join("mem_info_vram_total"), b"4096\n").unwrap();
        assert_eq!(sense_vram_under(dir.path()), None);
        // Unknown drivers still imply a generic gpu token.
        std::os::unix::fs::symlink("/sys/bus/pci/drivers/i915", device.join("driver")).unwrap();
        assert_eq!(detect_linux_tokens(dir.path()), vec!["gpu".to_string()]);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn nvml_fallback_sums_aggregate_and_sets_cuda() {
        let nvml = || {
            vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8000),
            }]
        };
        let sysfs = || {
            Some(VramSample {
                id: DeviceId::Shared,
                total_mb: 4096,
                free_mb: Some(4000),
            })
        };
        let summed = || {
            Some(VramSample {
                id: DeviceId::Shared,
                total_mb: 12288,
                free_mb: Some(12000),
            })
        };
        // Empty sysfs + NVML: aggregate is NVML alone, cuda keeps
        // the per-device vec, tokens vouched.
        let nvml_sum = || {
            Some(VramSample {
                id: DeviceId::Shared,
                total_mb: 8192,
                free_mb: Some(8000),
            })
        };
        assert_eq!(
            apply_nvml_fallback(None, Vec::new(), nvml()),
            (
                nvml_sum(),
                nvml(),
                vec!["gpu".to_string(), "cuda".to_string()]
            )
        );
        // No NVML anywhere: untouched, cuda unknown.
        assert_eq!(
            apply_nvml_fallback(None, Vec::new(), Vec::new()),
            (None, Vec::new(), Vec::new())
        );
        // Sysfs sample kept and summed; tokens union with cuda (no gpu dup).
        assert_eq!(
            apply_nvml_fallback(sysfs(), vec!["gpu".to_string()], nvml()),
            (
                summed(),
                nvml(),
                vec!["gpu".to_string(), "cuda".to_string()]
            )
        );
        // Tokens without a sample (nvidia_drm without meminfo):
        // NVML fills aggregate and cuda, tokens unchanged.
        assert_eq!(
            apply_nvml_fallback(None, vec!["gpu".to_string(), "cuda".to_string()], nvml()),
            (
                nvml_sum(),
                nvml(),
                vec!["gpu".to_string(), "cuda".to_string()]
            )
        );
        // Full DRM sample beside cuda: NVML sums in, never ignored.
        assert_eq!(
            apply_nvml_fallback(sysfs(), vec!["gpu".to_string(), "cuda".to_string()], nvml()),
            (
                summed(),
                nvml(),
                vec!["gpu".to_string(), "cuda".to_string()]
            )
        );
    }

    #[test]
    fn advertised_vram_requires_cap_and_hardware() {
        // No donor cap (fresh join): never advertise, sensed or not.
        assert_eq!(clamp_advertised_vram(None, Some(24576)), None);
        assert_eq!(clamp_advertised_vram(None, None), None);
        // Cap without sensed hardware: advertise nothing (would
        // lure jobs onto a GPU-less host).
        assert_eq!(clamp_advertised_vram(Some(24576), None), None);
        // Both: the operator ceiling wins over raw hardware.
        assert_eq!(clamp_advertised_vram(Some(8192), Some(24576)), Some(8192));
        assert_eq!(clamp_advertised_vram(Some(49152), Some(24576)), Some(24576));
    }

    #[test]
    fn detect_never_panics_and_shapes_cleanly() {
        let caps = detect_host_capabilities();
        // Internal consistency on every host: tokens from the fixed
        // vocabulary, free never above total.
        for token in &caps.capabilities {
            assert!(
                ["gpu", "cuda", "metal", "rocm", "kvm"].contains(&token.as_str()),
                "{token}"
            );
        }
        if let (Some(total), Some(free)) = (caps.vram_mb, caps.vram_free_mb) {
            assert!(free <= total);
        }
        // Per-device samples are consistent with the aggregate
        // (it sums them, so each fits inside it).
        for sample in caps.cuda_devices.iter().chain(&caps.rocm_devices) {
            if let Some(free) = sample.free_mb {
                assert!(free <= sample.total_mb);
            }
            if let Some(total) = caps.vram_mb {
                assert!(sample.total_mb <= total);
            }
        }
    }

    #[test]
    fn vendor_matcher_selects_per_vendor_samples() {
        let tokens = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let caps = HostCapabilities {
            vram_mb: Some(32768),
            vram_free_mb: Some(28672),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8192),
            }],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                free_mb: Some(20480),
            }],
            rocm_ordinals: vec!["card0".to_string()],
            capabilities: vec!["gpu".to_string(), "cuda".to_string(), "rocm".to_string()],
        };
        assert_eq!(
            caps.pick_devices(&tokens(&["cuda"]), 8192),
            vec![DevicePick {
                device_id: DeviceId::Cuda(0),
                total_mb: 8192,
                live_free_mb: 8192,
            }]
        );
        assert_eq!(
            caps.pick_devices(&tokens(&["rocm"]), 16384),
            vec![DevicePick {
                device_id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                live_free_mb: 20480,
            }]
        );
        // Both vendors: BOTH fitting devices pin together.
        assert_eq!(
            caps.pick_devices(&tokens(&["cuda", "rocm"]), 8192),
            vec![
                DevicePick {
                    device_id: DeviceId::Cuda(0),
                    total_mb: 8192,
                    live_free_mb: 8192,
                },
                DevicePick {
                    device_id: DeviceId::Rocm("card0".to_string()),
                    total_mb: 24576,
                    live_free_mb: 20480,
                },
            ]
        );
        // ...unless either side misses the floor (cuda:0 too small).
        assert!(caps
            .pick_devices(&tokens(&["cuda", "rocm"]), 16384)
            .is_empty());
        // Bare gpu: highest-headroom device, not the 32GB sum.
        assert_eq!(
            caps.pick_devices(&tokens(&["gpu"]), 16384),
            vec![DevicePick {
                device_id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                live_free_mb: 20480,
            }]
        );
        // Unknown vendor fails closed even with a fat aggregate.
        let cuda_blind = HostCapabilities {
            cuda_devices: Vec::new(),
            ..caps.clone()
        };
        assert!(cuda_blind.pick_devices(&tokens(&["cuda"]), 1).is_empty());
        // No devices (Metal): Shared pseudo-device, total proxy.
        let metal = HostCapabilities {
            vram_mb: Some(24576),
            vram_free_mb: None,
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "metal".to_string()],
        };
        assert_eq!(
            metal.pick_devices(&tokens(&["gpu"]), 8192),
            vec![DevicePick {
                device_id: DeviceId::Shared,
                total_mb: 24576,
                live_free_mb: 24576,
            }]
        );
        assert!(HostCapabilities::default()
            .pick_devices(&tokens(&["gpu"]), 1)
            .is_empty());
    }

    #[test]
    fn per_device_matching_ignores_same_vendor_sums() {
        use crate::mesh::peer::parse_job_requirements;
        let tokens = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Two 8GB NVIDIA cards: 16GB summed, but no single device
        // fits a 12GB floor.
        let caps = HostCapabilities {
            vram_mb: Some(16384),
            vram_free_mb: Some(16384),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 8192,
                    free_mb: Some(8192),
                },
                VramSample {
                    id: DeviceId::Cuda(1),
                    total_mb: 8192,
                    free_mb: Some(8192),
                },
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        assert_eq!(
            caps.pick_devices(&tokens(&["cuda"]), 8192),
            vec![DevicePick {
                device_id: DeviceId::Cuda(0),
                total_mb: 8192,
                live_free_mb: 8192,
            }]
        );
        let big = parse_job_requirements(&labels(&["cuda", "vram-12gb"])).unwrap();
        let fits = parse_job_requirements(&labels(&["cuda", "vram-8gb"])).unwrap();
        assert!(!big.satisfied_by(&caps));
        assert!(fits.satisfied_by(&caps));
        assert_eq!(caps.advertisable_vram_mb(), Some(8192));
    }

    #[test]
    fn fragmented_free_picks_the_free_card() {
        let tokens = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Same totals, fragmented free: the matcher names the 15GB
        // card by identity.
        let caps = HostCapabilities {
            vram_mb: Some(32768),
            vram_free_mb: Some(16384),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 16384,
                    free_mb: Some(1024),
                },
                VramSample {
                    id: DeviceId::Cuda(1),
                    total_mb: 16384,
                    free_mb: Some(15360),
                },
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        assert_eq!(
            caps.pick_devices(&tokens(&["gpu"]), 8192),
            vec![DevicePick {
                device_id: DeviceId::Cuda(1),
                total_mb: 16384,
                live_free_mb: 15360,
            }]
        );
        // Cross-vendor ties break toward cuda, deterministically.
        let tied = HostCapabilities {
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 16384,
                free_mb: Some(15360),
            }],
            ..caps.clone()
        };
        assert_eq!(
            tied.pick_devices(&tokens(&["gpu"]), 8192),
            vec![DevicePick {
                device_id: DeviceId::Cuda(1),
                total_mb: 16384,
                live_free_mb: 15360,
            }]
        );
    }

    #[test]
    fn advertisable_vram_is_max_vendor_else_aggregate() {
        let mixed = HostCapabilities {
            vram_mb: Some(32768),
            vram_free_mb: Some(28672),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8192),
            }],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                free_mb: Some(20480),
            }],
            rocm_ordinals: vec!["card0".to_string()],
            capabilities: Vec::new(),
        };
        assert_eq!(mixed.advertisable_vram_mb(), Some(24576));
        let single = HostCapabilities {
            rocm_devices: Vec::new(),
            ..mixed.clone()
        };
        assert_eq!(single.advertisable_vram_mb(), Some(8192));
        let metal = HostCapabilities {
            vram_mb: Some(24576),
            vram_free_mb: None,
            ..HostCapabilities::default()
        };
        assert_eq!(metal.advertisable_vram_mb(), Some(24576));
        assert_eq!(HostCapabilities::default().advertisable_vram_mb(), None);
    }

    #[test]
    fn committed_view_matches_headroom_rule() {
        use std::collections::HashMap;
        let liabilities =
            |pairs: Vec<(DeviceId, u64)>| -> HashMap<DeviceId, u64> { pairs.into_iter().collect() };
        // Steady state: 12GB of liability against 4GB live routes
        // 0 (exact reserve parity: live - liability, saturating);
        // totals untouched.
        let steady = HostCapabilities {
            vram_mb: Some(16384),
            vram_free_mb: Some(4096),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 16384,
                free_mb: Some(4096),
            }],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: Vec::new(),
        };
        let capped =
            steady.with_committed_vram_holds(&liabilities(vec![(DeviceId::Cuda(0), 12288)]));
        assert_eq!(capped.vram_mb, Some(16384));
        assert_eq!(capped.vram_free_mb, Some(0));
        assert_eq!(capped.cuda_devices[0].free_mb, Some(0));
        // Burst window: telemetry not yet dropped (live 16GB) — the
        // 12GB liability still deflects via live - liability.
        let burst = HostCapabilities {
            vram_free_mb: Some(16384),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 16384,
                free_mb: Some(16384),
            }],
            ..steady.clone()
        };
        let capped =
            burst.with_committed_vram_holds(&liabilities(vec![(DeviceId::Cuda(0), 12288)]));
        assert_eq!(capped.vram_free_mb, Some(4096));
        assert_eq!(capped.cuda_devices[0].free_mb, Some(4096));
        // Per-device capping: a 16GB card0 hold never touches
        // card1 or CUDA legs (each leg nets only its own
        // liability; the aggregate nets the total).
        let mixed = HostCapabilities {
            vram_mb: Some(32768),
            vram_free_mb: Some(16384),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8192),
            }],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                free_mb: Some(8192),
            }],
            rocm_ordinals: vec!["card0".to_string()],
            capabilities: Vec::new(),
        };
        let capped = mixed.with_committed_vram_holds(&liabilities(vec![(
            DeviceId::Rocm("card0".to_string()),
            16384,
        )]));
        assert_eq!(capped.cuda_devices[0].free_mb, Some(8192));
        assert_eq!(capped.rocm_devices[0].free_mb, Some(0));
        assert_eq!(capped.vram_free_mb, Some(0));
        // Metal unknown-free: the total proxy nets the Shared
        // liability, so a 20GB hold on 24GB deflects.
        let metal = HostCapabilities {
            vram_mb: Some(24576),
            vram_free_mb: None,
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "metal".to_string()],
        };
        let capped = metal.with_committed_vram_holds(&liabilities(vec![(DeviceId::Shared, 20480)]));
        assert_eq!(capped.vram_mb, Some(24576));
        assert_eq!(capped.vram_free_mb, Some(4096));
        // Zero liabilities return the capabilities unchanged.
        assert_eq!(
            steady.with_committed_vram_holds(&liabilities(Vec::new())),
            steady
        );
        assert_eq!(
            metal.with_committed_vram_holds(&liabilities(Vec::new())),
            metal
        );
    }

    #[test]
    fn nvml_process_entries_parse_both_strides() {
        // One 16-byte v1 entry: pid 4242, 2GiB used.
        let mut v1 = vec![0u8; 16];
        v1[0..4].copy_from_slice(&4242u32.to_le_bytes());
        v1[8..16].copy_from_slice(&(2u64 << 30).to_le_bytes());
        assert_eq!(parse_nvml_process_entries(&v1, 16), vec![(4242, 2048)]);
        // One 24-byte v3 entry (same 16-byte prefix): identical parse.
        let mut v3 = vec![0u8; 24];
        v3[0..16].copy_from_slice(&v1);
        v3[16..20].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(parse_nvml_process_entries(&v3, 24), vec![(4242, 2048)]);
        // Two 24-byte v2 entries at exact offsets: per-entry pid,
        // used bytes, and MIG instance ids.
        let mut v2 = vec![0u8; 48];
        v2[0..4].copy_from_slice(&100u32.to_le_bytes());
        v2[8..16].copy_from_slice(&(1u64 << 30).to_le_bytes());
        v2[16..20].copy_from_slice(&3u32.to_le_bytes());
        v2[20..24].copy_from_slice(&5u32.to_le_bytes());
        v2[24..28].copy_from_slice(&200u32.to_le_bytes());
        v2[32..40].copy_from_slice(&(3u64 << 30).to_le_bytes());
        v2[40..44].copy_from_slice(&7u32.to_le_bytes());
        v2[44..48].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(
            parse_nvml_process_entries(&v2, 24),
            vec![(100, 1024), (200, 3072)]
        );
        // WDDM u64::MAX entries skip; trailing partial entries never panic.
        let mut max = vec![0u8; 16];
        max[0..4].copy_from_slice(&9u32.to_le_bytes());
        max[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse_nvml_process_entries(&max, 16).is_empty());
        assert!(parse_nvml_process_entries(&v1[..10], 16).is_empty());
        assert!(parse_nvml_process_entries(&v1, 8).is_empty());
    }

    #[test]
    fn fdinfo_entries_parse_client_device_and_kib() {
        let text = "\
pos:\t0
flags:\t02000002
drm-driver:\tamdgpu
drm-pdev:\t0000:C1:00.0
drm-client-id:\t7
drm-memory-vram:\t2097152 KiB
drm-memory-gtt:\t512 KiB
";
        assert_eq!(
            parse_fdinfo_entries(text),
            vec![("7".to_string(), "0000:C1:00.0".to_string(), 2097152)]
        );
        // Incomplete sections (no vram line) and malformed values skip.
        assert!(parse_fdinfo_entries("drm-client-id:\t7\ndrm-pdev:\tx\n").is_empty());
        assert!(parse_fdinfo_entries("drm-memory-vram:\tnot-a-number KiB\n").is_empty());
        assert!(parse_fdinfo_entries("pos:\t0\n").is_empty());
    }

    #[test]
    fn fdinfo_prefers_resident_and_scales_units() {
        // Both keys on one fd: resident wins (MiB scaled to KiB).
        let text = "\
drm-driver:\tamdgpu
drm-pdev:\t0000:c1:00.0
drm-client-id:\t7
drm-memory-vram:\t999999 KiB
drm-resident-vram:\t2048 MiB
";
        assert_eq!(
            parse_fdinfo_entries(text),
            vec![("7".to_string(), "0000:c1:00.0".to_string(), 2097152)]
        );
        // Legacy-only files still parse; GiB scales too.
        let legacy = "\
drm-client-id:\t3
drm-pdev:\t0000:c1:00.0
drm-memory-vram:\t2 GiB
";
        assert_eq!(
            parse_fdinfo_entries(legacy),
            vec![("3".to_string(), "0000:c1:00.0".to_string(), 2097152)]
        );
        // Unknown units and unit-less values never parse (a bare
        // number's scale is unknowable — never guess bytes).
        assert!(parse_fdinfo_entries(
            "drm-client-id:\t3\ndrm-pdev:\tx\ndrm-resident-vram:\t5 TiB\n"
        )
        .is_empty());
        assert!(parse_fdinfo_entries(
            "drm-client-id:\t3\ndrm-pdev:\tx\ndrm-resident-vram:\t4096\n"
        )
        .is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_tree_and_card_matching_attribute_per_card() {
        // Fake /proc: 100 with children 101 (child 102), plus an
        // unrelated pid 200 and junk entries. One comm carries a
        // paren+space to pin last-paren splitting.
        let proc = crate::test_support::TempDir::new("vram-proc").unwrap();
        let stat = |pid: u32, comm: &str, ppid: u32| {
            let dir = proc.path().join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("stat"),
                format!("{pid} ({comm}) R {ppid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"),
            )
            .unwrap();
        };
        stat(100, "worker", 1);
        stat(101, "ptxas (1)", 100);
        stat(102, "cc1", 101);
        stat(200, "other", 1);
        std::fs::create_dir_all(proc.path().join("self")).unwrap();
        let mut tree = descendant_pids_under(proc.path(), 100);
        tree.sort_unstable();
        assert_eq!(tree, vec![100, 101, 102]);
        assert_eq!(descendant_pids_under(proc.path(), 200), vec![200]);
        // Fake sysfs: card0/card1 with distinct PCI slots; card1's
        // uevent is missing (skips) until written below.
        let sysfs = crate::test_support::TempDir::new("vram-pci").unwrap();
        for card in ["card0", "card1"] {
            std::fs::create_dir_all(sysfs.path().join(card).join("device")).unwrap();
        }
        std::fs::write(
            sysfs.path().join("card0/device/uevent"),
            "DRIVER=amdgpu\nPCI_SLOT_NAME=0000:c1:00.0\n",
        )
        .unwrap();
        assert_eq!(
            drm_card_pci_slots(sysfs.path()),
            vec![("card0".to_string(), "0000:c1:00.0".to_string())]
        );
        // fdinfo: pid 101 uses 1GiB on card0 across two fds of one
        // client (deduped once), pid 200 uses card0 too but is
        // outside the tree (excluded).
        let fd = |pid: u32, name: &str, body: &str| {
            let dir = proc.path().join(pid.to_string()).join("fdinfo");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(name), body).unwrap();
        };
        let entry = |client: u32| {
            format!(
                "drm-driver:\tamdgpu\ndrm-pdev:\t0000:c1:00.0\ndrm-client-id:\t{client}\ndrm-memory-vram:\t1048576 KiB\n"
            )
        };
        fd(101, "9", &entry(7));
        fd(101, "10", &entry(7));
        fd(200, "9", &entry(3));
        let cards = drm_card_pci_slots(sysfs.path());
        assert_eq!(
            fdinfo_vram_for_pids(proc.path(), &cards, &[100, 101, 102]),
            vec![(DeviceId::Rocm("card0".to_string()), 1024)]
        );
        // Unknown PCI tags never match a card.
        fd(
            102,
            "9",
            "drm-driver:\tamdgpu\ndrm-pdev:\t0000:ff:00.0\ndrm-client-id:\t9\ndrm-memory-vram:\t1048576 KiB\n",
        );
        assert_eq!(
            fdinfo_vram_for_pids(proc.path(), &cards, &[100, 101, 102]),
            vec![(DeviceId::Rocm("card0".to_string()), 1024)]
        );
        // Fork-inherited fds share their client id across PIDs: the
        // same client 7 on pid 102 counts once per context, not
        // once per PID (still 1024MB, never 2048MB).
        fd(102, "10", &entry(7));
        assert_eq!(
            fdinfo_vram_for_pids(proc.path(), &cards, &[100, 101, 102]),
            vec![(DeviceId::Rocm("card0".to_string()), 1024)]
        );
    }

    #[test]
    fn kvm_probe_never_touches_gpu() {
        let caps = detect_kvm_capability();
        assert_eq!(caps.vram_mb, None);
        assert_eq!(caps.vram_free_mb, None);
        assert!(caps.cuda_devices.is_empty());
        assert!(caps.rocm_devices.is_empty());
        assert!(caps.capabilities.iter().all(|token| token == "kvm"));
    }

    #[tokio::test]
    async fn bounded_probe_succeeds_with_open_gate() {
        use std::sync::Arc;
        fn canned() -> HostCapabilities {
            HostCapabilities {
                vram_mb: Some(8192),
                capabilities: vec!["gpu".to_string()],
                ..HostCapabilities::default()
            }
        }
        let semaphore = Arc::new(tokio::sync::Semaphore::new(2));
        let caps = run_bounded_blocking(semaphore, std::time::Duration::from_secs(5), canned)
            .await
            .expect("open gate runs");
        assert_eq!(caps.vram_mb, Some(8192));
    }

    #[tokio::test]
    async fn bounded_probe_degrades_on_saturation() {
        use std::sync::Arc;
        let semaphore = Arc::new(tokio::sync::Semaphore::new(2));
        let _held_first = semaphore.clone().try_acquire_owned().unwrap();
        let _held_second = semaphore.clone().try_acquire_owned().unwrap();
        let caps = run_bounded_blocking(
            semaphore,
            std::time::Duration::from_secs(5),
            detect_host_capabilities,
        )
        .await;
        assert_eq!(caps, None);
    }

    #[tokio::test]
    async fn bounded_probe_degrades_on_timeout() {
        use std::sync::Arc;
        fn stall() -> HostCapabilities {
            std::thread::sleep(std::time::Duration::from_secs(30));
            HostCapabilities::default()
        }
        let semaphore = Arc::new(tokio::sync::Semaphore::new(2));
        let started = std::time::Instant::now();
        let caps =
            run_bounded_blocking(semaphore, std::time::Duration::from_millis(50), stall).await;
        assert_eq!(caps, None);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    /// Batch settle measurement degrades to `None` under a
    /// saturated gate (missing batches reset holds — stale
    /// credit never survives) and skips the gate entirely for
    /// empty input (`Some` with no entries). Live targets yield
    /// `Some`, dead targets yield `None` (reset, then release).
    #[tokio::test]
    async fn bounded_measure_degrades_on_saturation() {
        use std::sync::Arc;
        let live_sinks = SpawnPidSinks::new();
        live_sinks
            .pid
            .store(std::process::id(), std::sync::atomic::Ordering::Relaxed);
        // Unspawned pid 0: dead on every measuring platform.
        let dead_sinks = SpawnPidSinks::new();
        let targets = vec![
            HoldMeasureTarget {
                id: 7,
                sinks: live_sinks,
            },
            HoldMeasureTarget {
                id: 8,
                sinks: dead_sinks,
            },
        ];
        // Saturated gate: missing batch (resets holds on apply).
        let saturated = Arc::new(tokio::sync::Semaphore::new(2));
        let _held_first = saturated.clone().try_acquire_owned().unwrap();
        let _held_second = saturated.clone().try_acquire_owned().unwrap();
        assert_eq!(
            measure_holds_bounded(saturated, targets.clone()).await,
            None
        );
        // Open gate on Linux: the live target yields `Some`, the
        // dead target yields `None` (Windows needs a job object,
        // Metal never measures — both covered by the arms above).
        if cfg!(target_os = "linux") {
            let open = Arc::new(tokio::sync::Semaphore::new(2));
            let settled = measure_holds_bounded(open, targets)
                .await
                .expect("open gate measures");
            assert_eq!(settled.len(), 2);
            assert_eq!(settled[0].0, 7);
            assert!(settled[0].1.is_some());
            assert_eq!(settled[1], (8, None));
        }
        // Empty input never touches the gate (saturated or not):
        // present but entryless.
        assert_eq!(
            measure_holds_bounded(Arc::new(tokio::sync::Semaphore::new(0)), Vec::new()).await,
            Some(Vec::new())
        );
    }

    #[test]
    fn nvml_query_order_prefers_v2_then_v3_then_v1() {
        let order = nvml_process_query_order();
        assert_eq!(
            order[0].0,
            b"nvmlDeviceGetComputeRunningProcesses_v2".as_slice()
        );
        assert_eq!(order[0].1, 24);
        assert_eq!(
            order[1].0,
            b"nvmlDeviceGetComputeRunningProcesses_v3".as_slice()
        );
        assert_eq!(order[1].1, 24);
        assert_eq!(
            order[2].0,
            b"nvmlDeviceGetComputeRunningProcesses".as_slice()
        );
        assert_eq!(order[2].1, 16);
    }

    #[test]
    fn drm_sort_key_orders_cards_numerically() {
        let key = |card: &str| drm_card_sort_key(&DeviceId::Rocm(card.to_string()));
        assert!(key("card2") < key("card10"));
        assert!(key("card1") < key("card2"));
        assert_eq!(key("card0").0, 0);
        // Exotic links sort last, stably by name.
        assert!(key("card10") < key("cardX"));
        assert!(key("cardX") < key("cardY"));
        assert!(key("card10") < key("gpu0"));
    }

    #[test]
    fn placement_env_pins_cuda_rocm_dual_and_shared() {
        // card0 is unreadable (absent from rocm_devices) but
        // still owns ordinal 0 in the ROCr device order.
        let host = HostCapabilities {
            vram_mb: Some(32768),
            vram_free_mb: Some(32768),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 8192,
                    free_mb: Some(8192),
                },
                VramSample {
                    id: DeviceId::Cuda(2),
                    total_mb: 16384,
                    free_mb: Some(16384),
                },
            ],
            rocm_devices: vec![
                VramSample {
                    id: DeviceId::Rocm("card2".to_string()),
                    total_mb: 24576,
                    free_mb: Some(24576),
                },
                VramSample {
                    id: DeviceId::Rocm("card5".to_string()),
                    total_mb: 24576,
                    free_mb: Some(24576),
                },
            ],
            rocm_ordinals: vec![
                "card0".to_string(),
                "card2".to_string(),
                "card5".to_string(),
            ],
            capabilities: vec!["gpu".to_string()],
        };
        let pick = |id: DeviceId| DevicePick {
            device_id: id,
            total_mb: 8192,
            live_free_mb: 8192,
        };
        // CUDA: order pin plus index list.
        assert_eq!(
            host.placement_env(&[pick(DeviceId::Cuda(2))]),
            vec![
                ("CUDA_DEVICE_ORDER".to_string(), "PCI_BUS_ID".to_string()),
                ("CUDA_VISIBLE_DEVICES".to_string(), "2".to_string()),
            ]
        );
        // ROCm: ordinal-table position, ROCR-only (card5 is
        // ordinal 2 here — the unreadable card0 still counts).
        assert_eq!(
            host.placement_env(&[pick(DeviceId::Rocm("card5".to_string()))]),
            vec![("ROCR_VISIBLE_DEVICES".to_string(), "2".to_string()),]
        );
        // Dual-vendor: both families pinned at once.
        assert_eq!(
            host.placement_env(&[
                pick(DeviceId::Cuda(0)),
                pick(DeviceId::Rocm("card2".to_string())),
            ]),
            vec![
                ("CUDA_DEVICE_ORDER".to_string(), "PCI_BUS_ID".to_string()),
                ("CUDA_VISIBLE_DEVICES".to_string(), "0".to_string()),
                ("ROCR_VISIBLE_DEVICES".to_string(), "1".to_string()),
            ]
        );
        // Empty table: sorted-devices fallback (card5 is
        // position 1 among the two readable cards).
        let legacy = HostCapabilities {
            rocm_ordinals: Vec::new(),
            ..host.clone()
        };
        assert_eq!(
            legacy.placement_env(&[pick(DeviceId::Rocm("card5".to_string()))]),
            vec![("ROCR_VISIBLE_DEVICES".to_string(), "1".to_string()),]
        );
        // Shared picks and empty input pin nothing.
        assert!(host.placement_env(&[pick(DeviceId::Shared)]).is_empty());
        assert!(host.placement_env(&[]).is_empty());
        // Cards absent from this host skip instead of emitting a
        // wrong ordinal.
        assert!(host
            .placement_env(&[pick(DeviceId::Rocm("card9".to_string()))])
            .is_empty());
    }

    #[test]
    fn placed_picks_skip_committed_cards_and_pin_env() {
        use std::collections::HashMap;
        // Two 16GB CUDA cards, both idle on raw telemetry — but a
        // 12GB hold pins Cuda(0), so the second 12GB offer must
        // land on Cuda(1) with matching env.
        let host = HostCapabilities {
            vram_mb: Some(32768),
            vram_free_mb: Some(32768),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 16384,
                    free_mb: Some(16384),
                },
                VramSample {
                    id: DeviceId::Cuda(1),
                    total_mb: 16384,
                    free_mb: Some(16384),
                },
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let liabilities: HashMap<DeviceId, u64> =
            [(DeviceId::Cuda(0), 12288)].into_iter().collect();
        let caps = ["cuda".to_string()];
        let (picks, env) = host.placed_picks(&liabilities, &caps, 12288);
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].device_id, DeviceId::Cuda(1));
        assert_eq!(picks[0].live_free_mb, 16384);
        assert_eq!(
            env,
            vec![
                ("CUDA_DEVICE_ORDER".to_string(), "PCI_BUS_ID".to_string()),
                ("CUDA_VISIBLE_DEVICES".to_string(), "1".to_string()),
            ]
        );
        // Fully committed: empty picks and env (fail closed).
        let full: HashMap<DeviceId, u64> = [(DeviceId::Cuda(0), 12288), (DeviceId::Cuda(1), 12288)]
            .into_iter()
            .collect();
        let (picks, env) = host.placed_picks(&full, &caps, 12288);
        assert!(picks.is_empty());
        assert!(env.is_empty());
    }
}

//! Read-only accelerator telemetry + host capability detection.
//!
//! Zero-dependency sensing for routing and donor gating: VRAM totals
//! (sysfs / NVML / Metal, whichever answers first) and capability
//! tokens (`gpu`, `cuda`, `metal`, `rocm`, `kvm`). Everything here is
//! read-only and fail-open: unknown hardware reports `None`/empty,
//! never an error — callers decide whether unknown blocks (GPU jobs
//! fail closed on unknown VRAM; CPU jobs never notice).

use std::path::Path;

/// Stable per-device identity for hold pinning and usage
/// attribution.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DeviceId {
    /// NVML device index.
    Cuda(u32),
    /// DRM card name (`card0`).
    Rocm(String),
    /// Generic PCI display card the NVML/amdgpu sensors do not
    /// own (Intel, future vendors): vendor slug + DRM card name.
    Generic { vendor: String, card: String },
    /// Unattributed/aggregate device (Metal, or summed readings
    /// that name no single card).
    Shared,
}

impl DeviceId {
    /// Stable key (`cuda:0`, `rocm:card0`, `<vendor>:<card>`,
    /// `shared`) for hold records and logs.
    pub fn key(&self) -> String {
        match self {
            DeviceId::Cuda(index) => format!("cuda:{index}"),
            DeviceId::Rocm(card) => format!("rocm:{card}"),
            DeviceId::Generic { vendor, card } => format!("{vendor}:{card}"),
            DeviceId::Shared => "shared".to_string(),
        }
    }
}

/// Deterministic device order for best-fit tiebreaks: CUDA
/// indices first, then ROCm cards by name, then generic cards
/// by (vendor, card), then Shared.
fn device_sort_key(id: &DeviceId) -> (u8, u32, &str, &str) {
    match id {
        DeviceId::Cuda(index) => (0, *index, "", ""),
        DeviceId::Rocm(card) => (1, 0, "", card.as_str()),
        DeviceId::Generic { vendor, card } => (2, 0, vendor.as_str(), card.as_str()),
        DeviceId::Shared => (3, 0, "", ""),
    }
}

/// Normalize a GPU product name (NVML `nvmlDeviceGetName`, e.g.
/// "NVIDIA H100 80GB HBM3", "NVIDIA GeForce RTX 4090", "Tesla
/// T4") to a stable lowercase SKU slug (`h100`, `rtx-4090`,
/// `t4`). Matching is token-exact (`a100` never matches the
/// `a1000` token) after lowercasing and vendor-prefix stripping.
/// Returns `None` for empty or unrecognized names — fail open:
/// the device still routes by VRAM, it just never matches a
/// `gpu-<sku>` pin. Shared by the NVML sensor and the
/// `gpu-<sku>` label parser so both spell SKUs identically.
/// `generic-<vendor>` is the safe explicit fallback: generic
/// PCI devices pin by vendor slug without ever colliding with
/// sensed product SKUs.
pub fn normalize_gpu_sku(product_name: &str) -> Option<String> {
    const VENDOR_FILLER: [&str; 8] = [
        "nvidia",
        "tesla",
        "geforce",
        "quadro",
        "titan",
        "datacenter",
        "amd",
        "intel",
    ];
    const EXACT_SKUS: [&str; 28] = [
        "h100", "h200", "b100", "b200", "gb200", "a100", "a40", "a30", "a16", "a10", "a2", "l40s",
        "l40", "l4", "t4", "v100", "p100", "p40", "p4", "k80", "m60", "mi100", "mi210", "mi250",
        "mi300x", "mi300a", "mi325x", "radeon",
    ];
    let lowered = product_name.to_ascii_lowercase();
    let raw: Vec<&str> = lowered
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    // Safe generic fallback (`generic-intel`, `generic-pci-1af4`):
    // explicit vendor pins for generic PCI devices, checked on
    // raw tokens (before filler stripping eats `intel`). A bare
    // `generic` (no vendor) falls through to `None` below.
    if raw.first().is_some_and(|first| *first == "generic") && raw.len() >= 2 {
        return Some(raw.join("-"));
    }
    let tokens: Vec<String> = raw
        .into_iter()
        .filter(|token| !VENDOR_FILLER.contains(token))
        .map(str::to_string)
        .collect();
    if tokens.is_empty() {
        return None;
    }
    // RTX compounds first (`rtx 4090` -> `rtx-4090`, `rtx pro
    // 6000` -> `rtx-pro-6000`, `rtx a6000` -> `rtx-a6000`).
    for window in tokens.windows(3) {
        if window[0] == "rtx" && window[1] == "pro" && window[2].chars().all(|c| c.is_ascii_digit())
        {
            return Some(format!("rtx-pro-{}", window[2]));
        }
    }
    for window in tokens.windows(2) {
        if window[0] == "rtx" {
            if window[1].chars().all(|c| c.is_ascii_digit()) {
                return Some(format!("rtx-{}", window[1]));
            }
            if let Some(model) = window[1].strip_prefix('a') {
                if model.chars().all(|c| c.is_ascii_digit()) {
                    return Some(format!("rtx-a{model}"));
                }
            }
        }
        if window[0] == "gtx" && window[1].chars().all(|c| c.is_ascii_digit()) {
            return Some(format!("gtx-{}", window[1]));
        }
        if window[0] == "rx" && window[1].chars().all(|c| c.is_ascii_digit()) {
            return Some(format!("rx-{}", window[1]));
        }
        if window[0] == "arc" {
            return Some(format!("arc-{}", window[1]));
        }
        // Intel Data Center GPU Max (`max 1550` -> `max-1550`).
        // Digits required: bare marketing "max" (Max-Q) must not
        // mint a pin.
        if window[0] == "max" && window[1].chars().all(|c| c.is_ascii_digit()) {
            return Some(format!("max-{}", window[1]));
        }
    }
    // Bare 4-digit GeForce numbers (`gpu-4090` label form).
    if tokens.len() == 1 && tokens[0].len() == 4 && tokens[0].chars().all(|c| c.is_ascii_digit()) {
        return Some(format!("rtx-{}", tokens[0]));
    }
    tokens
        .iter()
        .find(|token| EXACT_SKUS.contains(&token.as_str()))
        .cloned()
}

/// One VRAM reading in megabytes (a single device, or a
/// host-aggregate sum tagged [`DeviceId::Shared`]). `free_mb` is
/// `None` where only totals are known (macOS Metal reports
/// per-process allocation, never host-wide free — callers must
/// not mistake it for headroom). Identity legs (`product_name`,
/// `gpu_sku`, `compute_cap`) are `None` wherever the sensor
/// cannot report them — SKU-less devices still route by VRAM,
/// they just never match a `gpu-<sku>` pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VramSample {
    pub id: DeviceId,
    pub total_mb: u64,
    pub free_mb: Option<u64>,
    /// Raw product name (NVML `nvmlDeviceGetName`, e.g.
    /// "NVIDIA H100 80GB HBM3").
    pub product_name: Option<String>,
    /// Normalized SKU slug from [`normalize_gpu_sku`] (e.g.
    /// `h100`, `rtx-4090`, `t4`).
    pub gpu_sku: Option<String>,
    /// CUDA compute capability `(major, minor)` (NVML only).
    pub compute_cap: Option<(u32, u32)>,
}

impl VramSample {
    /// Display tag for the compute capability (`sm-90`), or
    /// `None` where the sensor reports none.
    pub fn compute_cap_tag(&self) -> Option<String> {
        self.compute_cap
            .map(|(major, minor)| format!("sm-{major}{minor}"))
    }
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
    /// Per-device generic PCI samples (Intel, future vendors the
    /// NVML/amdgpu sensors do not own), in deterministic
    /// (vendor, card) order. Cards without exposed sysfs VRAM
    /// register presence with `total_mb == 0` (visible in
    /// inventory, never VRAM-schedulable).
    pub generic_devices: Vec<VramSample>,
    /// Capability tokens: subset of `gpu/cuda/metal/rocm/kvm`.
    pub capabilities: Vec<String>,
}

/// Order two samples by `(effective_free, total)` for
/// selection (ascending wins best-fit, descending wins
/// max-headroom). Id is deliberately NOT a leg: ties keep the
/// earliest input, and callers pre-sort by id so ties resolve
/// to the lowest id under every policy.
fn sample_order(a: &VramSample, b: &VramSample) -> std::cmp::Ordering {
    (a.free_mb.unwrap_or(a.total_mb), a.total_mb)
        .cmp(&(b.free_mb.unwrap_or(b.total_mb), b.total_mb))
}

/// Cross-vendor final between one CUDA and one ROCm pick: the
/// policy winner by `(live_free, total, id)`, ties toward CUDA.
fn pick_cross_vendor(
    cuda: &DevicePick,
    rocm: &DevicePick,
    policy: crate::mesh::peer::SelectionPolicy,
) -> DevicePick {
    use crate::mesh::peer::SelectionPolicy;
    use std::cmp::Ordering;
    let order = (rocm.live_free_mb, rocm.total_mb).cmp(&(cuda.live_free_mb, cuda.total_mb));
    match policy {
        SelectionPolicy::MaxHeadroom => {
            if order == Ordering::Greater {
                rocm.clone()
            } else {
                cuda.clone()
            }
        }
        SelectionPolicy::BestFit | SelectionPolicy::LocalFirst => {
            if order == Ordering::Less {
                rocm.clone()
            } else {
                cuda.clone()
            }
        }
    }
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
        product_name: None,
        gpu_sku: None,
        compute_cap: None,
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
    /// this floor under the default [`SelectionPolicy`](crate::mesh::peer::SelectionPolicy) (best
    /// fit, no SKU pin): the lowest-qualifying fitting device
    /// per required vendor (total AND effective-free each cover
    /// the floor), both vendors for dual jobs, or the Shared
    /// aggregate pseudo-device on device-less hosts (Metal).
    /// Empty means fail closed. Routing and reservation share
    /// this picker, so placement can never disagree between
    /// them. (Callers skip matching entirely for zero floors —
    /// CPU/KVM jobs never need a device.)
    pub fn pick_devices(&self, tokens: &[String], need_mb: u64) -> Vec<DevicePick> {
        self.pick_devices_with_policy(
            tokens,
            need_mb,
            crate::mesh::peer::SelectionPolicy::default(),
            None,
        )
    }

    /// [`Self::pick_devices`] with an explicit policy and an
    /// optional `gpu-<sku>` pin. A pin restricts candidates to
    /// devices whose sensed [`VramSample::gpu_sku`] matches
    /// (SKU-less devices never match — pinned jobs fail closed
    /// on unsensed hardware). Candidates filter to fitting
    /// devices first, then policy selection chooses among them,
    /// so a small fitting card always beats an unfitting big one
    /// no matter the policy.
    pub fn pick_devices_with_policy(
        &self,
        tokens: &[String],
        need_mb: u64,
        policy: crate::mesh::peer::SelectionPolicy,
        gpu_sku: Option<&str>,
    ) -> Vec<DevicePick> {
        self.pick_n_devices_with_policy(tokens, need_mb, 1, policy, gpu_sku)
    }

    /// [`Self::pick_devices_with_policy`] generalized to `count`
    /// cards for one distributed job (`gpu-count-N`): the same
    /// eligibility filter (total AND effective-free floors plus
    /// the SKU pin), then a deterministic policy rank, then an
    /// atomic take of `count` cards from a single vendor — dual
    /// `cuda`+`rocm` takes `count` from EACH side. `count == 0`
    /// picks nothing. Fewer than `count` qualifying cards on the
    /// chosen side fails closed (empty) — a `gpu-count-2` job
    /// never silently degrades to one card — and the shared-UMA
    /// fallback never satisfies `count > 1`.
    pub fn pick_n_devices_with_policy(
        &self,
        tokens: &[String],
        need_mb: u64,
        count: u32,
        policy: crate::mesh::peer::SelectionPolicy,
        gpu_sku: Option<&str>,
    ) -> Vec<DevicePick> {
        use crate::mesh::peer::SelectionPolicy;
        if count == 0 {
            return Vec::new();
        }
        let wants = |token: &str| tokens.iter().any(|have| have == token);
        // Eligibility needs total AND effective-free (free
        // proxies total where unsensed), plus the SKU pin when set.
        let fits = |sample: &VramSample| {
            sample.total_mb >= need_mb
                && sample.free_mb.unwrap_or(sample.total_mb) >= need_mb
                && gpu_sku.is_none_or(|sku| sample.gpu_sku.as_deref() == Some(sku))
        };
        let pick = |sample: &VramSample| DevicePick {
            device_id: sample.id.clone(),
            total_mb: sample.total_mb,
            live_free_mb: sample.free_mb.unwrap_or(sample.total_mb),
        };
        // Rank one vendor side and take `count`, atomically:
        // fewer than `count` fitting cards yields nothing. Sort
        // by id first, then STABLY by policy rank, so ties keep
        // the lowest id under EVERY policy, independent of
        // sensor entry order.
        let select_n = |devices: &[VramSample], n: u32| -> Vec<DevicePick> {
            let mut candidates: Vec<VramSample> =
                devices.iter().filter(|d| fits(d)).cloned().collect();
            candidates.sort_by(|a, b| device_sort_key(&a.id).cmp(&device_sort_key(&b.id)));
            match policy {
                SelectionPolicy::MaxHeadroom => candidates.sort_by(|a, b| sample_order(b, a)),
                SelectionPolicy::BestFit | SelectionPolicy::LocalFirst => {
                    candidates.sort_by(sample_order);
                }
            }
            if (candidates.len() as u64) < u64::from(n) {
                return Vec::new();
            }
            candidates.iter().take(n as usize).map(pick).collect()
        };
        match (wants("cuda"), wants("rocm")) {
            // Dual-vendor: BOTH sides pin `count` fitting
            // devices, or the whole pick fails (atomic at the
            // hold).
            (true, true) => {
                let cuda = select_n(&self.cuda_devices, count);
                let rocm = select_n(&self.rocm_devices, count);
                if cuda.is_empty() || rocm.is_empty() {
                    Vec::new()
                } else {
                    cuda.into_iter().chain(rocm).collect()
                }
            }
            (true, false) => select_n(&self.cuda_devices, count),
            (false, true) => select_n(&self.rocm_devices, count),
            (false, false) => {
                if count == 1 {
                    // Single-card cross-vendor final: the policy
                    // winner of the two side-bests, ties toward
                    // cuda (explicit compare — `max` keeps the
                    // LAST maximum). Generic backs bare-gpu jobs
                    // only when NEITHER vendor sensor fits —
                    // explicit sensors always outrank generic.
                    let cuda_best = select_n(&self.cuda_devices, 1).into_iter().next();
                    let rocm_best = select_n(&self.rocm_devices, 1).into_iter().next();
                    return match (cuda_best, rocm_best) {
                        (Some(c), Some(r)) => {
                            vec![pick_cross_vendor(&c, &r, policy)]
                        }
                        (Some(device), None) | (None, Some(device)) => vec![device],
                        (None, None) => {
                            match select_n(&self.generic_devices, 1).into_iter().next() {
                                Some(generic) => vec![generic],
                                None => self.shared_fallback_pick(need_mb),
                            }
                        }
                    };
                }
                // Unspecified-vendor multi-card: one vendor must
                // back all `count` cards alone. Cuda first (the
                // single-card tie-break), rocm when cuda cannot
                // satisfy the full count, generic last, else fail
                // closed — never split across vendors, never the
                // shared fallback.
                let cuda = select_n(&self.cuda_devices, count);
                if !cuda.is_empty() {
                    return cuda;
                }
                let rocm = select_n(&self.rocm_devices, count);
                if !rocm.is_empty() {
                    return rocm;
                }
                select_n(&self.generic_devices, count)
            }
        }
    }

    /// Shared-aggregate fallback for device-less hosts (Metal):
    /// the aggregate stands in as one pseudo-device. Discrete
    /// cards sensed but unfitting fail closed (empty) — the
    /// aggregate must never authorize a job no single card can
    /// back.
    fn shared_fallback_pick(&self, need_mb: u64) -> Vec<DevicePick> {
        if !self.cuda_devices.is_empty()
            || !self.rocm_devices.is_empty()
            || !self.generic_devices.is_empty()
        {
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
    /// against this host's `rocm_ordinals` table, generic picks
    /// emit `ONEAPI_DEVICE_SELECTOR=level_zero:<ords>` (plus
    /// `ZE_AFFINITY_MASK=<ords>` when an Intel card is picked).
    /// Shared picks and empty input emit nothing (CPU/KVM jobs
    /// never constrain devices); unresolvable cards skip.
    pub fn placement_env(&self, picks: &[DevicePick]) -> Vec<(String, String)> {
        let mut cuda: Vec<String> = Vec::new();
        let mut rocm: Vec<String> = Vec::new();
        let mut oneapi: Vec<String> = Vec::new();
        let mut affinity: Vec<String> = Vec::new();
        for pick in picks {
            match &pick.device_id {
                DeviceId::Cuda(index) => cuda.push(index.to_string()),
                DeviceId::Rocm(card) => {
                    if let Some(ordinal) = self.rocm_ordinal(card) {
                        rocm.push(ordinal.to_string());
                    }
                }
                id @ DeviceId::Generic { vendor, .. } => {
                    if let Some(ordinal) = self.generic_ordinal(id) {
                        oneapi.push(ordinal.to_string());
                        if vendor == "intel" {
                            affinity.push(ordinal.to_string());
                        }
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
        if !oneapi.is_empty() {
            env.push((
                "ONEAPI_DEVICE_SELECTOR".to_string(),
                format!("level_zero:{}", oneapi.join(",")),
            ));
        }
        if !affinity.is_empty() {
            env.push(("ZE_AFFINITY_MASK".to_string(), affinity.join(",")));
        }
        env
    }

    /// Level-Zero ordinal for one generic device: its position
    /// in the deterministically ordered `generic_devices` slice
    /// (same order for every probe, so ordinals are stable).
    /// A missing device skips.
    fn generic_ordinal(&self, id: &DeviceId) -> Option<usize> {
        self.generic_devices.iter().position(|s| &s.id == id)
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
        self.placed_picks_with_policy(
            liabilities,
            capabilities,
            needed_mb,
            crate::mesh::peer::SelectionPolicy::default(),
            None,
        )
    }

    /// [`Self::placed_picks`] with an explicit selection policy
    /// and an optional `gpu-<sku>` pin (see
    /// [`Self::pick_devices_with_policy`]).
    pub fn placed_picks_with_policy(
        &self,
        liabilities: &std::collections::HashMap<DeviceId, u64>,
        capabilities: &[String],
        needed_mb: u64,
        policy: crate::mesh::peer::SelectionPolicy,
        gpu_sku: Option<&str>,
    ) -> (Vec<DevicePick>, Vec<(String, String)>) {
        self.placed_picks_with_count(liabilities, capabilities, needed_mb, 1, policy, gpu_sku)
    }

    /// [`Self::placed_picks_with_policy`] generalized to `count`
    /// cards for one distributed job (`gpu-count-N`): pick on
    /// this host capped by live hold liabilities, re-anchor
    /// budgets to raw telemetry for the reserve check, and
    /// derive the child env from the picks (comma-separated
    /// `CUDA_VISIBLE_DEVICES` / `ROCR_VISIBLE_DEVICES`). Empty
    /// picks means fail closed.
    pub fn placed_picks_with_count(
        &self,
        liabilities: &std::collections::HashMap<DeviceId, u64>,
        capabilities: &[String],
        needed_mb: u64,
        count: u32,
        policy: crate::mesh::peer::SelectionPolicy,
        gpu_sku: Option<&str>,
    ) -> (Vec<DevicePick>, Vec<(String, String)>) {
        let routed = self.with_committed_vram_holds(liabilities);
        let picks = self.reanchor_picks(&routed.pick_n_devices_with_policy(
            capabilities,
            needed_mb,
            count,
            policy,
            gpu_sku,
        ));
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
                        .chain(&self.generic_devices)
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

    /// Deduped, sorted GPU SKU slugs sensed on this host
    /// (empty where no sensor reports product names).
    pub fn sku_inventory(&self) -> Vec<String> {
        let mut skus: Vec<String> = self
            .cuda_devices
            .iter()
            .chain(&self.rocm_devices)
            .chain(&self.generic_devices)
            .filter_map(|sample| sample.gpu_sku.clone())
            .collect();
        skus.sort();
        skus.dedup();
        skus
    }

    /// Announce-safe capability tokens for this host's SKU
    /// inventory (`gpu-sku:<slug>`, sorted, deduped). Tokens —
    /// not new wire fields — carry SKUs so v2.24.0 coordinators
    /// (which deny unknown announce fields) still parse.
    pub fn sku_tokens(&self) -> Vec<String> {
        self.sku_inventory()
            .into_iter()
            .map(|sku| format!("gpu-sku:{sku}"))
            .collect()
    }

    /// Discrete GPU cards sensed on this host (CUDA + ROCm +
    /// generic samples — a generic card with exposed sysfs VRAM
    /// is a pinnable card; presence-only cards count too since
    /// they back zero-floor `gpu` jobs). Shared-UMA aggregates
    /// (Metal) count zero: one logical pool is not N pinnable
    /// cards, and `gpu-count-N` routing must never treat it as
    /// such.
    pub fn gpu_count(&self) -> u32 {
        self.cuda_devices
            .len()
            .saturating_add(self.rocm_devices.len())
            .saturating_add(self.generic_devices.len()) as u32
    }

    /// Announce-safe device-count token (`gpu-count:<N>`) for
    /// `gpu-count-N` routing hints. Empty when no discrete card
    /// was sensed (no claim, like [`Self::sku_tokens`]) so
    /// v2.24.0 coordinators parse the announce unchanged.
    pub fn gpu_count_tokens(&self) -> Vec<String> {
        let count = self.gpu_count();
        if count == 0 {
            return Vec::new();
        }
        vec![format!("gpu-count:{count}")]
    }

    /// Scalar capacity for peer advertisement: the biggest
    /// single-device total when devices are sensed (a bare
    /// `vram-N` hint must fit ONE device), else the aggregate
    /// for single-source hosts (Metal) or unknown.
    pub fn advertisable_vram_mb(&self) -> Option<u64> {
        self.cuda_devices
            .iter()
            .chain(&self.rocm_devices)
            .chain(&self.generic_devices)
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
            .chain(capped.generic_devices.iter_mut())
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
/// Exactly one probe pass per platform: sysfs DRM walks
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
        generic_devices: Vec::new(),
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
        let (drm, mut tokens) = probe_linux_drm(Path::new("/sys/class/drm"));
        let generic_devices = probe_generic_drm(Path::new("/sys/class/drm"));
        if !generic_devices.is_empty() && !tokens.iter().any(|token| token == "gpu") {
            tokens.push("gpu".to_string());
        }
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
            generic_devices,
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
                generic_devices: Vec::new(),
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
                generic_devices: Vec::new(),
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
                // of NVIDIA — it stays in the rocm slice). Intel
                // Xe (and future PCI vendors) may also expose
                // meminfo: a vendor id that generic owns moves the
                // card to the generic slice instead — it must never
                // land in BOTH slices.
                if driver.as_deref() != Some("nvidia") {
                    let generic_owned = std::fs::read_to_string(device.join("vendor"))
                        .ok()
                        .and_then(|id| generic_pci_vendor(&id))
                        .is_some_and(|vendor| vendor != "nvidia" && vendor != "amd");
                    if generic_owned {
                        continue;
                    }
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
                        product_name: None,
                        gpu_sku: None,
                        compute_cap: None,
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
        product_name: None,
        gpu_sku: None,
        compute_cap: None,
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

/// Map a PCI vendor id (sysfs `device/vendor`, e.g. `0x8086`)
/// to a generic device vendor slug: known display vendors name
/// themselves, unknown-but-valid hex becomes `pci-<hex>`.
/// Malformed values fail closed (`None`, card skipped).
pub fn generic_pci_vendor(vendor_id: &str) -> Option<String> {
    let lowered = vendor_id.trim().to_ascii_lowercase();
    let hex = lowered.strip_prefix("0x").unwrap_or(&lowered);
    if hex.len() != 4 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match hex {
        "10de" => Some("nvidia".to_string()),
        "1002" => Some("amd".to_string()),
        "8086" => Some("intel".to_string()),
        _ => Some(format!("pci-{hex}")),
    }
}

/// Fallback SKU for a generic device vendor: `generic-<vendor>`.
/// Explicit opt-in pin (spelled identically by
/// [`normalize_gpu_sku`]); never collides with sensed SKUs.
pub fn generic_device_sku(vendor: &str) -> String {
    format!("generic-{vendor}")
}

/// True for PCI display-class codes (`0x03xxxx`: six hex digits
/// starting with `03`). Audio, USB, and bridge functions on the
/// same card never qualify.
#[cfg(any(target_os = "linux", test))]
fn is_display_class(class_id: &str) -> bool {
    let lowered = class_id.trim().to_ascii_lowercase();
    let hex = lowered.strip_prefix("0x").unwrap_or(&lowered);
    hex.len() == 6 && hex.starts_with("03") && hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// Walk DRM display-class cards once, returning generic samples
/// for vendors the NVML/amdgpu sensors do not own (Intel plus
/// future PCI GPUs). NVIDIA/AMD cards skip (owned by the
/// cuda/rocm sensors — never double-counted); non-display
/// classes and malformed ids skip. Sysfs VRAM (`mem_info_vram_*`,
/// falling back to Intel `lmem_total`/`lmem_used`) fills totals
/// when exposed, else the card registers presence (`total_mb == 0`,
/// visible in inventory, never VRAM-schedulable). Hermetic over
/// `root` (`/sys/class/drm` in production; fake roots in
/// tests). Sorted by [`device_sort_key`] (vendor, card).
#[cfg(target_os = "linux")]
fn probe_generic_drm(root: &Path) -> Vec<VramSample> {
    let mut devices = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !name.starts_with("card") || name.contains('-') {
                continue;
            }
            let device = entry.path().join("device");
            let class = std::fs::read_to_string(device.join("class")).unwrap_or_default();
            if !is_display_class(&class) {
                continue;
            }
            let vendor_id = std::fs::read_to_string(device.join("vendor")).unwrap_or_default();
            let Some(vendor) = generic_pci_vendor(&vendor_id) else {
                continue;
            };
            if vendor == "nvidia" || vendor == "amd" {
                continue;
            }
            // Intel kernel nodes expose `lmem_total`/`lmem_used`
            // instead of the amdgpu `mem_info_vram_*` ABI; try
            // both, with `lmem_used` optional (total-known /
            // free-unknown). Absent totals stay presence-only.
            let (total_mb, free_mb) = match (
                read_sysfs_u64(&device.join("mem_info_vram_total")),
                read_sysfs_u64(&device.join("mem_info_vram_used")),
            ) {
                (Some(total_b), Some(used_b)) => (
                    total_b / 1024 / 1024,
                    Some(total_b.saturating_sub(used_b) / 1024 / 1024),
                ),
                _ => match (
                    read_sysfs_u64(&device.join("lmem_total")),
                    read_sysfs_u64(&device.join("lmem_used")),
                ) {
                    (Some(total_b), used_b) => (
                        total_b / 1024 / 1024,
                        used_b.map(|used| total_b.saturating_sub(used) / 1024 / 1024),
                    ),
                    _ => (0, None),
                },
            };
            devices.push(VramSample {
                id: DeviceId::Generic {
                    vendor: vendor.clone(),
                    card: name,
                },
                total_mb,
                free_mb,
                product_name: None,
                gpu_sku: Some(generic_device_sku(&vendor)),
                compute_cap: None,
            });
        }
    }
    devices.sort_by(|a, b| device_sort_key(&a.id).cmp(&device_sort_key(&b.id)));
    devices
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
            product_name: None,
            gpu_sku: None,
            compute_cap: None,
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
    /// Optional product-name query (`nvmlDeviceGetName_v2`,
    /// else `nvmlDeviceGetName`; `None` on older drivers — SKU
    /// sensing degrades, VRAM sensing never breaks).
    device_get_name:
        Option<unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_char, u32) -> i32>,
    /// Optional compute-capability query (`None` on older
    /// drivers, same fail-open rule).
    device_get_compute_capability: Option<
        unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *mut std::ffi::c_int,
            *mut std::ffi::c_int,
        ) -> i32,
    >,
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
    /// Load the vendor library and resolve the four required
    /// entry points plus the two optional identity queries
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
        // its exact C signature; a short required table fails the
        // load, while missing optional identity symbols degrade to
        // `None` (VRAM sensing proceeds without SKU data).
        unsafe {
            let sym = |name: &[u8]| nvml_symbol(handle, name);
            let init = sym(b"nvmlInit")?;
            let device_get_handle = sym(b"nvmlDeviceGetHandleByIndex")?;
            let memory_info = sym(b"nvmlDeviceGetMemoryInfo")?;
            let shutdown = sym(b"nvmlShutdown")?;
            let name_ptr = sym(b"nvmlDeviceGetName_v2").or_else(|| sym(b"nvmlDeviceGetName"));
            let device_get_name = name_ptr.map(|ptr| {
                std::mem::transmute::<
                    *mut std::ffi::c_void,
                    unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_char, u32) -> i32,
                >(ptr)
            });
            let device_get_compute_capability =
                sym(b"nvmlDeviceGetCudaComputeCapability").map(|ptr| {
                    std::mem::transmute::<
                        *mut std::ffi::c_void,
                        unsafe extern "C" fn(
                            *mut std::ffi::c_void,
                            *mut std::ffi::c_int,
                            *mut std::ffi::c_int,
                        ) -> i32,
                    >(ptr)
                });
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
                device_get_name,
                device_get_compute_capability,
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

/// NVML product name for one device handle (`None` when the
/// symbol is absent or the call fails — SKU sensing degrades,
/// VRAM sensing proceeds).
#[cfg(any(target_os = "linux", windows))]
fn nvml_device_product_name(nvml: &Nvml, device: *mut std::ffi::c_void) -> Option<String> {
    let query = nvml.device_get_name?;
    // 128 bytes covers the v1 64-byte and v2 96-byte name
    // buffers with room to spare.
    let mut buf = [0 as std::ffi::c_char; 128];
    // SAFETY: live NVML handle, valid out-buffer with its exact
    // length; non-zero return fails open.
    if unsafe { query(device, buf.as_mut_ptr(), buf.len() as u32) } != 0 {
        return None;
    }
    // SAFETY: the driver NUL-terminates on success; the buffer
    // is stack-owned and outlives the read.
    let text = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_string())
}

/// CUDA compute capability `(major, minor)` for one device
/// handle (`None` when the symbol is absent, the call fails, or
/// the driver reports negative values).
#[cfg(any(target_os = "linux", windows))]
fn nvml_device_compute_capability(
    nvml: &Nvml,
    device: *mut std::ffi::c_void,
) -> Option<(u32, u32)> {
    let query = nvml.device_get_compute_capability?;
    let mut major: std::ffi::c_int = 0;
    let mut minor: std::ffi::c_int = 0;
    // SAFETY: live NVML handle, valid out-pointers; non-zero
    // return fails open.
    if unsafe { query(device, &mut major, &mut minor) } != 0 {
        return None;
    }
    Some((u32::try_from(major).ok()?, u32::try_from(minor).ok()?))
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
            let product_name = nvml_device_product_name(nvml, handle);
            let gpu_sku = product_name.as_deref().and_then(normalize_gpu_sku);
            devices.push(VramSample {
                id: DeviceId::Cuda(index),
                total_mb,
                free_mb: Some(info.free / 1024 / 1024),
                product_name,
                gpu_sku,
                compute_cap: nvml_device_compute_capability(nvml, handle),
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
        product_name: None,
        gpu_sku: None,
        compute_cap: None,
    })
}

// ================= hardware slices (Candidate W) =================
// Pure, deterministic hardware-slice discovery types: every
// parser below takes strings (or an injectable sysfs root) so
// unit tests pin behavior against fixtures — no GPU required.
// Whole devices only count as slices when hardware-walled
// (`dmem`); everything else is soft sharing gated by the
// planner's `advisory_ok` escape hatch.

/// Default runtime context headroom (MiB) subtracted before
/// slice-fit checks: CUDA context + driver reservations the job
/// can never spend.
pub const DEFAULT_SLICE_HEADROOM_MIB: u64 = 512;

/// Hardware-isolated GPU slice kind.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SliceKind {
    /// NVIDIA MIG GPU/Compute Instance pair.
    Mig { gi: u32, ci: u32 },
    /// AMD CDNA partition mode (compute × memory).
    AmdPartition {
        compute: AmdComputePartition,
        memory: AmdMemoryPartition,
    },
    /// Intel `xe` SR-IOV virtual function index.
    IntelVf { index: u32 },
    /// Whole device: isolated only behind a `dmem` wall, soft
    /// sharing otherwise (needs `advisory_ok`).
    WholeDevice { dmem_walled: bool },
}

/// AMD CDNA compute partition modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AmdComputePartition {
    Spx,
    Dpx,
    Qpx,
    Cpx,
}

/// AMD CDNA memory (NPS) partition modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AmdMemoryPartition {
    Nps1,
    Nps2,
    Nps4,
}

/// Parse an AMD `compute_partition` sysfs value (`SPX`/`DPX`/
/// `QPX`/`CPX`, case-insensitive, surrounding whitespace
/// tolerated). Anything else fails closed.
pub fn parse_amd_compute_partition(text: &str) -> Result<AmdComputePartition, String> {
    match text.trim().to_ascii_uppercase().as_str() {
        "SPX" => Ok(AmdComputePartition::Spx),
        "DPX" => Ok(AmdComputePartition::Dpx),
        "QPX" => Ok(AmdComputePartition::Qpx),
        "CPX" => Ok(AmdComputePartition::Cpx),
        other => Err(format!("unknown AMD compute_partition '{other}'")),
    }
}

/// Parse an AMD `memory_partition` sysfs value
/// (`NPS1`/`NPS2`/`NPS4`, case-insensitive). Anything else fails
/// closed.
pub fn parse_amd_memory_partition(text: &str) -> Result<AmdMemoryPartition, String> {
    match text.trim().to_ascii_uppercase().as_str() {
        "NPS1" => Ok(AmdMemoryPartition::Nps1),
        "NPS2" => Ok(AmdMemoryPartition::Nps2),
        "NPS4" => Ok(AmdMemoryPartition::Nps4),
        other => Err(format!("unknown AMD memory_partition '{other}'")),
    }
}

/// Read AMD partition mode from a card sysfs dir
/// (`compute_partition` + `memory_partition` files). Production
/// passes `/sys/class/drm/cardN/device`; tests pass fixtures.
#[cfg(target_os = "linux")]
pub fn read_amd_partitions_from(
    sysfs_card_dir: &Path,
) -> Result<(AmdComputePartition, AmdMemoryPartition), String> {
    let compute_raw = std::fs::read_to_string(sysfs_card_dir.join("compute_partition"))
        .map_err(|e| format!("read compute_partition: {e}"))?;
    let memory_raw = std::fs::read_to_string(sysfs_card_dir.join("memory_partition"))
        .map_err(|e| format!("read memory_partition: {e}"))?;
    Ok((
        parse_amd_compute_partition(&compute_raw)?,
        parse_amd_memory_partition(&memory_raw)?,
    ))
}

/// Intel `xe` SR-IOV layout: enabled VF count plus per-VF VRAM
/// quotas in MiB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelVfLayout {
    pub num_vfs: u32,
    pub vf_quotas_mib: Vec<u64>,
}

/// Parse an Intel `sriov_numvfs` value (plain decimal).
pub fn parse_intel_numvfs(text: &str) -> Result<u32, String> {
    text.trim()
        .parse::<u32>()
        .map_err(|e| format!("bad sriov_numvfs '{}': {e}", text.trim()))
}

/// Parse one Intel per-VF `vram_quota` value (MiB, plain
/// decimal).
pub fn parse_intel_vf_quota_mib(text: &str) -> Result<u64, String> {
    text.trim()
        .parse::<u64>()
        .map_err(|e| format!("bad vram_quota '{}': {e}", text.trim()))
}

/// Read Intel SR-IOV layout from a PF device dir:
/// `sriov_numvfs` plus `virtfn{i}/vram_quota` for each enabled
/// VF. Production passes the PF `/sys/.../device` dir; tests
/// pass fixtures.
#[cfg(target_os = "linux")]
pub fn read_intel_vf_layout_from(device_dir: &Path) -> Result<IntelVfLayout, String> {
    let num_raw = std::fs::read_to_string(device_dir.join("sriov_numvfs"))
        .map_err(|e| format!("read sriov_numvfs: {e}"))?;
    let num_vfs = parse_intel_numvfs(&num_raw)?;
    let mut vf_quotas_mib = Vec::new();
    for index in 0..num_vfs {
        let quota_raw =
            std::fs::read_to_string(device_dir.join(format!("virtfn{index}")).join("vram_quota"))
                .map_err(|e| format!("read virtfn{index}/vram_quota: {e}"))?;
        vf_quotas_mib.push(parse_intel_vf_quota_mib(&quota_raw)?);
    }
    Ok(IntelVfLayout {
        num_vfs,
        vf_quotas_mib,
    })
}

/// Verify Intel VF quotas fit the card: `sum(vf_quotas) +
/// pf_reserve <= physical_vram` (all MiB). Over-commitment,
/// arithmetic overflow, or a quota count mismatch fails closed.
/// Returns the summed VF quotas on success.
pub fn check_intel_vf_quotas(
    vf_quotas_mib: &[u64],
    pf_reserve_mib: u64,
    physical_vram_mib: u64,
) -> Result<u64, String> {
    let mut total = pf_reserve_mib;
    for quota in vf_quotas_mib {
        total = total
            .checked_add(*quota)
            .ok_or_else(|| "Intel VF quotas overflow u64".to_string())?;
    }
    if total > physical_vram_mib {
        return Err(format!(
            "Intel VF quotas over-commit: {total} MiB ({} VFs + {pf_reserve_mib} PF reserve) exceeds {physical_vram_mib} MiB physical",
            vf_quotas_mib.len()
        ));
    }
    Ok(total - pf_reserve_mib)
}

/// Parse a MIG `(gi, ci)` pair from an NVIDIA capability path:
/// the `gi{N}` and `ci{M}` path segments (e.g.
/// `/proc/driver/nvidia/capabilities/mig/gi3/ci0/access`).
/// Returns `None` when the segments are absent or malformed —
/// callers skip non-MIG nodes rather than erroring.
pub fn parse_mig_cap_gi_ci(path: &Path) -> Option<(u32, u32)> {
    let mut gi = None;
    let mut ci = None;
    for component in path.components() {
        let text = component.as_os_str().to_str()?;
        if let Some(id) = text.strip_prefix("gi") {
            gi = id.parse::<u32>().ok();
        } else if let Some(id) = text.strip_prefix("ci") {
            ci = ci.or_else(|| id.parse::<u32>().ok());
        }
    }
    match (gi, ci) {
        (Some(gi), Some(ci)) => Some((gi, ci)),
        _ => None,
    }
}

/// Parse a MIG `(gi, ci)` pair from a CDI device name. Accepted
/// shapes: `N:M` and `N-M` (decimal GPU-instance and
/// compute-instance ids). Anything else fails closed with the
/// offending name attached.
pub fn parse_mig_device_name(name: &str) -> Result<(u32, u32), String> {
    let (gi_raw, ci_raw) = name
        .split_once(':')
        .or_else(|| name.split_once('-'))
        .ok_or_else(|| format!("MIG device name '{name}' is not '<gi>:<ci>'"))?;
    let gi = gi_raw
        .parse::<u32>()
        .map_err(|_| format!("MIG device name '{name}' has a non-decimal gi"))?;
    let ci = ci_raw
        .parse::<u32>()
        .map_err(|_| format!("MIG device name '{name}' has a non-decimal ci"))?;
    Ok((gi, ci))
}

/// Hardware slice inventory counts by kind (MIG GPU/CI
/// pairs, AMD partitioned cards, Intel `xe` VFs). Display
/// only (`runner doctor`, fleet telemetry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SliceInventoryCounts {
    pub mig: u32,
    pub amd_partition: u32,
    pub xe_vf: u32,
}

impl SliceInventoryCounts {
    /// Whether any slice was counted.
    pub fn any(self) -> bool {
        self.mig > 0 || self.amd_partition > 0 || self.xe_vf > 0
    }
}

/// Count hardware slices from a `/proc`-shaped NVIDIA driver
/// root plus a `/sys`-shaped DRM class dir (production:
/// `/proc/driver/nvidia` + `/sys/class/drm`; tests pass
/// fixtures). Fail-open: unreadable roots and unparseable
/// nodes count zero, never error — sensing must not fail a
/// diagnostic.
#[cfg(target_os = "linux")]
pub fn count_gpu_slices_from(
    proc_driver_nvidia: &Path,
    sys_class_drm: &Path,
) -> SliceInventoryCounts {
    let mig = std::fs::read_dir(proc_driver_nvidia.join("capabilities/mig"))
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| {
                    entry.file_name().to_str().is_some_and(|name| {
                        name.starts_with("gi") && name[2..].parse::<u32>().is_ok()
                    })
                })
                .map(|gi| {
                    std::fs::read_dir(gi.path())
                        .map(|cis| {
                            cis.flatten()
                                .filter(|entry| {
                                    entry.file_name().to_str().is_some_and(|name| {
                                        name.starts_with("ci") && name[2..].parse::<u32>().is_ok()
                                    })
                                })
                                .count() as u32
                        })
                        .unwrap_or(0)
                })
                .sum()
        })
        .unwrap_or(0);
    let mut amd_partition = 0u32;
    let mut xe_vf = 0u32;
    if let Ok(cards) = std::fs::read_dir(sys_class_drm) {
        for card in cards.flatten() {
            // Primary-card rule (same as `probe_linux_drm` /
            // `probe_generic_drm`, plus the numeric suffix):
            // `renderD*`, connectors (`card0-DP-1`), and
            // `version` share their PCI `device` trees with a
            // primary `cardN` — counting them would double-count
            // the same hardware.
            let is_primary = card.file_name().to_str().is_some_and(|name| {
                name.starts_with("card") && !name.contains('-') && name[4..].parse::<u32>().is_ok()
            });
            if !is_primary {
                continue;
            }
            let device = card.path().join("device");
            if read_amd_partitions_from(&device).is_ok() {
                amd_partition += 1;
            }
            if let Ok(raw) = std::fs::read_to_string(device.join("sriov_numvfs")) {
                if let Ok(num) = parse_intel_numvfs(&raw) {
                    xe_vf += num;
                }
            }
        }
    }
    SliceInventoryCounts {
        mig,
        amd_partition,
        xe_vf,
    }
}

/// Hardware slice inventory is Linux sysfs-shaped: every other
/// platform counts zero slices.
#[cfg(not(target_os = "linux"))]
pub fn count_gpu_slices_from(
    _proc_driver_nvidia: &Path,
    _sys_class_drm: &Path,
) -> SliceInventoryCounts {
    SliceInventoryCounts::default()
}

/// One schedulable hardware slice (or whole device).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceCandidate {
    /// Stable owner key (`cuda:0`, `rocm:card1`, PCI BDF, ...).
    pub device: String,
    pub kind: SliceKind,
    /// Usable slice VRAM in MiB (before headroom).
    pub vram_mib: u64,
    /// True hardware isolation (MIG/XCP/VF/`dmem` wall).
    pub isolated: bool,
    /// Vendor profile name (`1g.5gb`, `SPX+NPS4`, `vf-4g`, ...).
    pub profile: Option<String>,
}

/// Deterministic kind rank for planner tiebreaks (MIG, then AMD
/// partitions, then Intel VFs, then whole devices).
fn slice_kind_rank(kind: &SliceKind) -> u8 {
    match kind {
        SliceKind::Mig { .. } => 0,
        SliceKind::AmdPartition { .. } => 1,
        SliceKind::IntelVf { .. } => 2,
        SliceKind::WholeDevice { .. } => 3,
    }
}

/// Discovered schedulable slices across all local GPUs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuSliceInventory {
    pub slices: Vec<SliceCandidate>,
}

impl GpuSliceInventory {
    /// Empty inventory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Push one candidate (builder style for inventory assembly).
    pub fn push(mut self, slice: SliceCandidate) -> Self {
        self.slices.push(slice);
        self
    }

    /// Candidates sorted deterministically (device key, kind
    /// rank, VRAM): stable iteration for planners and logs.
    pub fn sorted(&self) -> Vec<SliceCandidate> {
        let mut out = self.slices.clone();
        out.sort_by(|a, b| {
            (a.device.as_str(), slice_kind_rank(&a.kind), a.vram_mib).cmp(&(
                b.device.as_str(),
                slice_kind_rank(&b.kind),
                b.vram_mib,
            ))
        });
        out
    }
}

/// One PCI GPU function for correlation (BDF + vendor slug).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciGpu {
    /// Full PCI domain:BDF (`0000:01:00.0`).
    pub bdf: String,
    /// Lowercase vendor slug (`nvidia`, `amd`, `intel`, ...).
    pub vendor: String,
}

/// One DRI card for correlation (card + render node + BDF read
/// from the `device` symlink target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriCard {
    pub card: String,
    pub render: Option<String>,
    pub bdf: String,
}

/// One GPU with its PCI, DRI, and CDI identities joined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelatedGpu {
    pub bdf: String,
    pub vendor: String,
    pub card: Option<String>,
    pub render: Option<String>,
    pub cdi: Vec<String>,
}

/// Join PCI BDFs, DRI cards, and CDI device names into
/// per-GPU records on heterogeneous multi-vendor hosts.
/// Deterministic: GPUs sort by BDF; positional CDI indices
/// resolve per-vendor over BDF-sorted PCI lists, so a second
/// vendor's cards can never shift the first vendor's indices
/// (no index drift). DRI cards with unknown BDFs and CDI names
/// that match nothing are dropped, never guessed.
pub fn correlate_pci_dri_cdi(
    pci: &[PciGpu],
    dri: &[DriCard],
    cdi: &[String],
) -> Vec<CorrelatedGpu> {
    let mut sorted_pci: Vec<&PciGpu> = pci.iter().collect();
    sorted_pci.sort_by(|a, b| a.bdf.cmp(&b.bdf));
    let mut out: Vec<CorrelatedGpu> = sorted_pci
        .iter()
        .map(|gpu| CorrelatedGpu {
            bdf: gpu.bdf.clone(),
            vendor: gpu.vendor.clone(),
            card: None,
            render: None,
            cdi: Vec::new(),
        })
        .collect();
    for card in dri {
        if let Some(slot) = out.iter_mut().find(|slot| slot.bdf == card.bdf) {
            slot.card = Some(card.card.clone());
            slot.render = card.render.clone();
        }
    }
    for name in cdi {
        let (vendor_domain, device) = match name.split_once('/') {
            Some(pair) => pair,
            None => continue,
        };
        let (_class, requested) = match device.split_once('=') {
            Some(pair) => pair,
            None => continue,
        };
        let vendor_slug = vendor_domain.split('.').next().unwrap_or("");
        if let Ok(index) = requested.parse::<usize>() {
            // Bare per-vendor ordinal over BDF-sorted PCI slots.
            for (ordinal, slot) in out
                .iter_mut()
                .filter(|slot| slot.vendor == vendor_slug)
                .enumerate()
            {
                if ordinal == index {
                    slot.cdi.push(name.clone());
                    break;
                }
            }
        } else {
            // Exact names attach by DRI card/render name or BDF.
            for slot in out.iter_mut() {
                let card_hit = slot.card.as_deref().is_some_and(|c| c == requested);
                let render_hit = slot.render.as_deref().is_some_and(|r| r == requested);
                if card_hit || render_hit || requested.contains(slot.bdf.as_str()) {
                    slot.cdi.push(name.clone());
                    break;
                }
            }
        }
    }
    for slot in out.iter_mut() {
        slot.cdi.sort();
        slot.cdi.dedup();
    }
    out
}

/// Pick the smallest hardware slice holding `vram_mib` plus
/// `context_headroom_mib` (use [`DEFAULT_SLICE_HEADROOM_MIB`]
/// when the caller states none). `slice_profile` pins an exact
/// vendor profile when `Some`. Strict hardware-slice gating by
/// default: only `isolated` slices admit unless `advisory_ok`
/// explicitly allows unisolated soft/time sharing. Best-fit is
/// deterministic (VRAM, then device key, then kind rank).
/// Small slices that cannot hold context + request, profile
/// misses, and strict-mode soft-only inventories all fail
/// closed with the reason attached.
pub fn plan_gpu_slice_fit(
    vram_mib: u64,
    slice_profile: Option<&str>,
    context_headroom_mib: u64,
    advisory_ok: bool,
    slices: &[SliceCandidate],
) -> Result<SliceCandidate, String> {
    let need = vram_mib
        .checked_add(context_headroom_mib)
        .ok_or_else(|| "slice request overflows u64".to_string())?;
    let mut soft_only = false;
    let mut best: Option<&SliceCandidate> = None;
    for slice in slices {
        if let Some(profile) = slice_profile {
            if slice.profile.as_deref() != Some(profile) {
                continue;
            }
        }
        if slice.vram_mib < need {
            continue;
        }
        if !slice.isolated && !advisory_ok {
            soft_only = true;
            continue;
        }
        let key = (
            slice.vram_mib,
            slice.device.as_str(),
            slice_kind_rank(&slice.kind),
        );
        let better = best.is_none_or(|current: &SliceCandidate| {
            key < (
                current.vram_mib,
                current.device.as_str(),
                slice_kind_rank(&current.kind),
            )
        });
        if better {
            best = Some(slice);
        }
    }
    if let Some(fit) = best {
        return Ok(fit.clone());
    }
    if soft_only {
        return Err(format!(
            "no isolated hardware slice fits {vram_mib} MiB (+{context_headroom_mib} headroom): only unisolated soft sharing available (set advisory_ok to allow)"
        ));
    }
    Err(format!(
        "no hardware slice fits {vram_mib} MiB (+{context_headroom_mib} headroom)"
    ))
}

/// GPU driver model for VRAM-authority labeling: WDDM
/// shared-memory telemetry is NOT authoritative for VRAM
/// caps (the pool is paged host RAM); TCC is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GpuDriverModel {
    /// NVIDIA TCC (Tesla Compute Cluster): dedicated VRAM.
    Tcc,
    /// Windows Display Driver Model: shared/paged memory.
    Wddm,
    /// Undetected (non-NVIDIA hosts, missing tooling).
    Unknown,
}

impl GpuDriverModel {
    /// Whether telemetry under this model authoritatively
    /// measures dedicated VRAM (TCC only).
    pub fn is_vram_authoritative(self) -> bool {
        matches!(self, GpuDriverModel::Tcc)
    }
}

/// Parse a driver-model label (`TCC`/`WDDM`,
/// case-insensitive, e.g. from `nvidia-smi
/// --query-gpu=driver_model.current`). Anything
/// unrecognized — including empty input — labels `Unknown`
/// (labeling fails open; gating fails closed elsewhere).
pub fn parse_gpu_driver_model(text: &str) -> GpuDriverModel {
    match text.trim().to_ascii_uppercase().as_str() {
        "TCC" => GpuDriverModel::Tcc,
        "WDDM" => GpuDriverModel::Wddm,
        _ => GpuDriverModel::Unknown,
    }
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

    /// Build one fake PCI DRM card with class/vendor ids,
    /// optional `mem_info_vram_*` meminfo, and optional Intel
    /// `lmem_total`/`lmem_used` (`lmem_used` itself optional:
    /// total-known/free-unknown). Absent files model
    /// presence-only cards: detected, never VRAM-schedulable.
    /// Sysfs values carry trailing newlines, like the kernel.
    #[cfg(target_os = "linux")]
    fn fake_pci_card(
        root: &Path,
        name: &str,
        class: &str,
        vendor: &str,
        meminfo: Option<(u64, u64)>,
        lmem: Option<(u64, Option<u64>)>,
    ) {
        let device = root.join(name).join("device");
        std::fs::create_dir_all(&device).unwrap();
        std::fs::write(device.join("class"), format!("{class}\n")).unwrap();
        std::fs::write(device.join("vendor"), format!("{vendor}\n")).unwrap();
        if let Some((total, used)) = meminfo {
            std::fs::write(device.join("mem_info_vram_total"), format!("{total}\n")).unwrap();
            std::fs::write(device.join("mem_info_vram_used"), format!("{used}\n")).unwrap();
        }
        if let Some((total, used)) = lmem {
            std::fs::write(device.join("lmem_total"), format!("{total}\n")).unwrap();
            if let Some(used) = used {
                std::fs::write(device.join("lmem_used"), format!("{used}\n")).unwrap();
            }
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
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
            product_name: None,
            gpu_sku: None,
            compute_cap: None,
        };
        assert_eq!(
            drm.aggregate,
            Some(VramSample {
                id: DeviceId::Shared,
                total_mb: 24576,
                free_mb: Some(20480),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
            product_name: None,
            gpu_sku: None,
            compute_cap: None,
        }];
        let (aggregate, cuda_devices, tokens) =
            apply_nvml_fallback(drm.aggregate, tokens, nvml.clone());
        let caps = HostCapabilities {
            generic_devices: Vec::new(),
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
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }]
        };
        let sysfs = || {
            Some(VramSample {
                id: DeviceId::Shared,
                total_mb: 4096,
                free_mb: Some(4000),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            })
        };
        let summed = || {
            Some(VramSample {
                id: DeviceId::Shared,
                total_mb: 12288,
                free_mb: Some(12000),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            })
        };
        // Empty sysfs + NVML: aggregate is NVML alone, cuda keeps
        // the per-device vec, tokens vouched.
        let nvml_sum = || {
            Some(VramSample {
                id: DeviceId::Shared,
                total_mb: 8192,
                free_mb: Some(8000),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
            generic_devices: Vec::new(),
            vram_mb: Some(32768),
            vram_free_mb: Some(28672),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8192),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                free_mb: Some(20480),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
            generic_devices: Vec::new(),
            cuda_devices: Vec::new(),
            ..caps.clone()
        };
        assert!(cuda_blind.pick_devices(&tokens(&["cuda"]), 1).is_empty());
        // No devices (Metal): Shared pseudo-device, total proxy.
        let metal = HostCapabilities {
            generic_devices: Vec::new(),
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
            generic_devices: Vec::new(),
            vram_mb: Some(16384),
            vram_free_mb: Some(16384),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 8192,
                    free_mb: Some(8192),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Cuda(1),
                    total_mb: 8192,
                    free_mb: Some(8192),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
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
            generic_devices: Vec::new(),
            vram_mb: Some(32768),
            vram_free_mb: Some(16384),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 16384,
                    free_mb: Some(1024),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Cuda(1),
                    total_mb: 16384,
                    free_mb: Some(15360),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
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
            generic_devices: Vec::new(),
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 16384,
                free_mb: Some(15360),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
            generic_devices: Vec::new(),
            vram_mb: Some(32768),
            vram_free_mb: Some(28672),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8192),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                free_mb: Some(20480),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_ordinals: vec!["card0".to_string()],
            capabilities: Vec::new(),
        };
        assert_eq!(mixed.advertisable_vram_mb(), Some(24576));
        let single = HostCapabilities {
            generic_devices: Vec::new(),
            rocm_devices: Vec::new(),
            ..mixed.clone()
        };
        assert_eq!(single.advertisable_vram_mb(), Some(8192));
        let metal = HostCapabilities {
            generic_devices: Vec::new(),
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
            generic_devices: Vec::new(),
            vram_mb: Some(16384),
            vram_free_mb: Some(4096),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 16384,
                free_mb: Some(4096),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
            generic_devices: Vec::new(),
            vram_free_mb: Some(16384),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 16384,
                free_mb: Some(16384),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
            generic_devices: Vec::new(),
            vram_mb: Some(32768),
            vram_free_mb: Some(16384),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8192),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                free_mb: Some(8192),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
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
            generic_devices: Vec::new(),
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
                generic_devices: Vec::new(),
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
            generic_devices: Vec::new(),
            vram_mb: Some(32768),
            vram_free_mb: Some(32768),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 8192,
                    free_mb: Some(8192),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Cuda(2),
                    total_mb: 16384,
                    free_mb: Some(16384),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
            ],
            rocm_devices: vec![
                VramSample {
                    id: DeviceId::Rocm("card2".to_string()),
                    total_mb: 24576,
                    free_mb: Some(24576),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Rocm("card5".to_string()),
                    total_mb: 24576,
                    free_mb: Some(24576),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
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
            generic_devices: Vec::new(),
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
            generic_devices: Vec::new(),
            vram_mb: Some(32768),
            vram_free_mb: Some(32768),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 16384,
                    free_mb: Some(16384),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Cuda(1),
                    total_mb: 16384,
                    free_mb: Some(16384),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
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

    /// One fake NVML card with a SKU slug.
    fn sku_sample(id: DeviceId, total_mb: u64, free_mb: u64, sku: &str) -> VramSample {
        VramSample {
            id,
            total_mb,
            free_mb: Some(free_mb),
            product_name: None,
            gpu_sku: Some(sku.to_string()),
            compute_cap: None,
        }
    }

    #[test]
    fn normalize_gpu_sku_covers_standard_cards() {
        let cases = [
            ("NVIDIA H100 80GB HBM3", "h100"),
            ("NVIDIA H200", "h200"),
            ("NVIDIA A100-SXM4-80GB", "a100"),
            ("NVIDIA A40", "a40"),
            ("NVIDIA L40S", "l40s"),
            ("NVIDIA L4", "l4"),
            ("Tesla T4", "t4"),
            ("NVIDIA GeForce RTX 4090", "rtx-4090"),
            ("NVIDIA GeForce RTX 5090", "rtx-5090"),
            ("NVIDIA RTX PRO 6000 Blackwell", "rtx-pro-6000"),
            ("NVIDIA RTX A6000", "rtx-a6000"),
            ("NVIDIA RTX 6000 Ada Generation", "rtx-6000"),
            ("Tesla V100-SXM2-16GB", "v100"),
            ("Tesla P100-PCIE-16GB", "p100"),
            ("Tesla K80", "k80"),
            ("NVIDIA GeForce GTX 1080", "gtx-1080"),
            ("AMD Instinct MI210", "mi210"),
            ("AMD Instinct MI325X", "mi325x"),
            ("AMD Radeon RX 7900 XTX", "rx-7900"),
            ("Intel Arc A770 Graphics", "arc-a770"),
            ("Intel Data Center GPU Max 1550", "max-1550"),
            ("NVIDIA GB200 NVL72", "gb200"),
            ("generic-intel", "generic-intel"),
            ("generic-pci-1af4", "generic-pci-1af4"),
        ];
        for (name, want) in cases {
            assert_eq!(normalize_gpu_sku(name).as_deref(), Some(want), "{name}");
        }
        // Unknown, empty, and near-miss names fail open to None
        // (VRAM routing still works; `gpu-<sku>` pins never match).
        // Bare marketing words (`Max-Q`) and a vendor-less
        // `generic` must never mint a pin.
        for name in [
            "",
            "   ",
            "TPU v4",
            "Apple M4 Pro",
            "Some Future Card X1",
            "Max-Q",
            "generic",
        ] {
            assert_eq!(normalize_gpu_sku(name), None, "{name}");
        }
        // Token-exact: `a100` never matches the `a1000` token.
        assert_eq!(
            normalize_gpu_sku("RTX A1000"),
            Some("rtx-a1000".to_string())
        );
        assert_eq!(normalize_gpu_sku("a1000"), None);
    }

    #[test]
    fn normalize_gpu_sku_accepts_label_forms() {
        for (label, want) in [
            ("h100", "h100"),
            ("rtx-pro-6000", "rtx-pro-6000"),
            ("5090", "rtx-5090"),
            ("4090", "rtx-4090"),
            ("l4", "l4"),
            ("t4", "t4"),
            ("gb200", "gb200"),
            ("mi325x", "mi325x"),
            ("max-1550", "max-1550"),
            ("generic-intel", "generic-intel"),
        ] {
            assert_eq!(normalize_gpu_sku(label).as_deref(), Some(want), "{label}");
        }
    }

    #[test]
    fn generic_pci_vendor_maps_known_and_unknown_ids() {
        for (id, want) in [
            ("0x10de", "nvidia"),
            ("0X1002", "amd"),
            ("0x8086\n", "intel"),
            ("8086", "intel"),
            ("0x1af4", "pci-1af4"),
            ("0xABCD", "pci-abcd"),
        ] {
            assert_eq!(generic_pci_vendor(id).as_deref(), Some(want), "{id:?}");
        }
        // Malformed ids fail closed (card skipped, never misowned).
        for id in ["", "0x", "0x123", "0x12345", "0xZZZZ", "hello", "0x 123"] {
            assert_eq!(generic_pci_vendor(id), None, "{id:?}");
        }
        assert_eq!(generic_device_sku("intel"), "generic-intel");
        assert_eq!(generic_device_sku("pci-1af4"), "generic-pci-1af4");
    }

    #[test]
    fn display_class_accepts_only_0x03xxxx() {
        for class in ["0x030000", "0x030200", "0X038000", "030000", "0x030000\n"] {
            assert!(is_display_class(class), "{class:?}");
        }
        // Audio, USB, bridges, and malformed codes never qualify.
        for class in [
            "0x040300",
            "0x0c0330",
            "0x060400",
            "0x020000",
            "",
            "0x03000",
            "0x0300000",
            "vga",
        ] {
            assert!(!is_display_class(class), "{class:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_generic_drm_owns_only_unclaimed_display_cards() {
        let dir = crate::test_support::TempDir::new("vram-generic").unwrap();
        // Intel card with meminfo (16 GiB, 4 GiB used) — the
        // generic slice owns it, the rocm slice must not.
        fake_pci_card(
            dir.path(),
            "card0",
            "0x030000",
            "0x8086",
            Some((16 << 30, 4 << 30)),
            None,
        );
        // NVIDIA + AMD display cards: owned by the cuda/rocm
        // sensors, never double-counted here (`nvidia_drm`
        // exposes no meminfo files on real hardware).
        fake_pci_card(dir.path(), "card1", "0x030200", "0x10de", None, None);
        fake_pci_card(
            dir.path(),
            "card2",
            "0x030000",
            "0x1002",
            Some((24 << 30, 2 << 30)),
            None,
        );
        // Audio-class function, malformed vendor, and a
        // presence-only card (no meminfo files).
        fake_pci_card(dir.path(), "card3", "0x040300", "0x8086", None, None);
        fake_pci_card(dir.path(), "card4", "0x030000", "bogus", None, None);
        fake_pci_card(dir.path(), "card5", "0x030000", "0x8086", None, None);
        // Unknown-but-valid vendor gets a `pci-<hex>` slug.
        fake_pci_card(
            dir.path(),
            "card6",
            "0x030000",
            "0x1af4",
            Some((4 << 30, 0)),
            None,
        );
        // Intel `lmem` ABI: full pair, total-only, and a card
        // exposing both ABIs at once (`mem_info` wins).
        fake_pci_card(
            dir.path(),
            "card7",
            "0x030000",
            "0x8086",
            None,
            Some((32 << 30, Some(8 << 30))),
        );
        fake_pci_card(
            dir.path(),
            "card8",
            "0x030000",
            "0x8086",
            None,
            Some((16 << 30, None)),
        );
        fake_pci_card(
            dir.path(),
            "card9",
            "0x030000",
            "0x8086",
            Some((8 << 30, 1 << 30)),
            Some((64 << 30, Some(0))),
        );

        let generic = probe_generic_drm(dir.path());
        assert_eq!(
            generic,
            vec![
                VramSample {
                    id: DeviceId::Generic {
                        vendor: "intel".to_string(),
                        card: "card0".to_string(),
                    },
                    total_mb: 16384,
                    free_mb: Some(12288),
                    product_name: None,
                    gpu_sku: Some("generic-intel".to_string()),
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Generic {
                        vendor: "intel".to_string(),
                        card: "card5".to_string(),
                    },
                    total_mb: 0,
                    free_mb: None,
                    product_name: None,
                    gpu_sku: Some("generic-intel".to_string()),
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Generic {
                        vendor: "intel".to_string(),
                        card: "card7".to_string(),
                    },
                    total_mb: 32768,
                    free_mb: Some(24576),
                    product_name: None,
                    gpu_sku: Some("generic-intel".to_string()),
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Generic {
                        vendor: "intel".to_string(),
                        card: "card8".to_string(),
                    },
                    total_mb: 16384,
                    free_mb: None,
                    product_name: None,
                    gpu_sku: Some("generic-intel".to_string()),
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Generic {
                        vendor: "intel".to_string(),
                        card: "card9".to_string(),
                    },
                    total_mb: 8192,
                    free_mb: Some(7168),
                    product_name: None,
                    gpu_sku: Some("generic-intel".to_string()),
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Generic {
                        vendor: "pci-1af4".to_string(),
                        card: "card6".to_string(),
                    },
                    total_mb: 4096,
                    free_mb: Some(4096),
                    product_name: None,
                    gpu_sku: Some("generic-pci-1af4".to_string()),
                    compute_cap: None,
                },
            ]
        );
        // No double ownership: the Intel meminfo card must not
        // also appear in the rocm slice (only the AMD card does).
        let (drm, _) = probe_linux_drm(dir.path());
        assert_eq!(drm.rocm_devices.len(), 1);
        assert_eq!(drm.rocm_devices[0].id, DeviceId::Rocm("card2".to_string()));
    }

    #[test]
    fn generic_backs_bare_gpu_jobs_after_vendor_sensors() {
        use crate::mesh::peer::SelectionPolicy;
        let generic_id = DeviceId::Generic {
            vendor: "intel".to_string(),
            card: "card0".to_string(),
        };
        let caps = HostCapabilities {
            vram_mb: Some(24576),
            vram_free_mb: Some(20480),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8192),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            generic_devices: vec![VramSample {
                id: generic_id.clone(),
                total_mb: 16384,
                free_mb: Some(16384),
                product_name: None,
                gpu_sku: Some("generic-intel".to_string()),
                compute_cap: None,
            }],
            ..HostCapabilities::default()
        };
        let bare_gpu = vec!["gpu".to_string()];
        // Neither vendor sensor fits 12 GiB: generic backs it.
        let picks = caps.pick_devices_with_policy(&bare_gpu, 12288, SelectionPolicy::BestFit, None);
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].device_id, generic_id);
        // A fitting CUDA card always outranks generic.
        let picks = caps.pick_devices_with_policy(&bare_gpu, 4096, SelectionPolicy::BestFit, None);
        assert_eq!(
            picks.iter().map(|p| &p.device_id).collect::<Vec<_>>(),
            vec![&DeviceId::Cuda(0)]
        );
        // Vendor-pinned jobs never see generic (contract: a
        // `cuda` pin that no CUDA card can back fails closed).
        let cuda_only = vec!["gpu".to_string(), "cuda".to_string()];
        assert!(caps
            .pick_devices_with_policy(&cuda_only, 12288, SelectionPolicy::BestFit, None)
            .is_empty());
        // Generic pins match by sensed fallback SKU.
        let picks = caps.pick_devices_with_policy(
            &bare_gpu,
            12288,
            SelectionPolicy::BestFit,
            Some("generic-intel"),
        );
        assert_eq!(picks.len(), 1);
        // Placement pins the generic ordinal via Level Zero,
        // plus the Intel affinity mask.
        let env = caps.placement_env(&picks);
        assert_eq!(
            env,
            vec![
                (
                    "ONEAPI_DEVICE_SELECTOR".to_string(),
                    "level_zero:0".to_string()
                ),
                ("ZE_AFFINITY_MASK".to_string(), "0".to_string()),
            ]
        );
        // Inventory counts and advertises generic cards.
        assert_eq!(caps.gpu_count(), 2);
        assert_eq!(caps.gpu_count_tokens(), vec!["gpu-count:2".to_string()]);
        assert!(caps
            .sku_tokens()
            .contains(&"gpu-sku:generic-intel".to_string()));
        assert_eq!(caps.advertisable_vram_mb(), Some(16384));
        // Holds cap generic free legs exactly like vendor cards,
        // and re-anchor restores raw telemetry for the reserve.
        let mut liabilities = std::collections::HashMap::new();
        liabilities.insert(generic_id.clone(), 12288);
        let capped = caps.with_committed_vram_holds(&liabilities);
        assert_eq!(capped.generic_devices[0].free_mb, Some(4096));
        let reanchored = caps.reanchor_picks(&picks);
        assert_eq!(reanchored[0].live_free_mb, 16384);
    }

    #[test]
    fn presence_only_generic_cards_never_schedule_vram() {
        use crate::mesh::peer::SelectionPolicy;
        let caps = HostCapabilities {
            generic_devices: vec![VramSample {
                id: DeviceId::Generic {
                    vendor: "intel".to_string(),
                    card: "card0".to_string(),
                },
                total_mb: 0,
                free_mb: None,
                product_name: None,
                gpu_sku: Some("generic-intel".to_string()),
                compute_cap: None,
            }],
            ..HostCapabilities::default()
        };
        let bare_gpu = vec!["gpu".to_string()];
        // Any positive floor fails closed on unknown capacity.
        assert!(caps
            .pick_devices_with_policy(&bare_gpu, 1, SelectionPolicy::BestFit, None)
            .is_empty());
        // Presence still counts (the card backs zero-floor jobs).
        assert_eq!(caps.gpu_count(), 1);
    }

    #[test]
    fn non_intel_generic_picks_skip_affinity_mask() {
        let caps = HostCapabilities {
            generic_devices: vec![VramSample {
                id: DeviceId::Generic {
                    vendor: "pci-1af4".to_string(),
                    card: "card0".to_string(),
                },
                total_mb: 4096,
                free_mb: Some(4096),
                product_name: None,
                gpu_sku: Some("generic-pci-1af4".to_string()),
                compute_cap: None,
            }],
            ..HostCapabilities::default()
        };
        let picks = caps.pick_devices(&["gpu".to_string()], 1024);
        assert_eq!(picks.len(), 1);
        // Level-Zero selector only: the affinity mask is Intel's.
        assert_eq!(
            caps.placement_env(&picks),
            vec![(
                "ONEAPI_DEVICE_SELECTOR".to_string(),
                "level_zero:0".to_string()
            )]
        );
    }

    #[test]
    fn compute_cap_tag_formats_sm() {
        let tagged = VramSample {
            id: DeviceId::Cuda(0),
            total_mb: 81920,
            free_mb: Some(81920),
            product_name: None,
            gpu_sku: Some("h100".to_string()),
            compute_cap: Some((9, 0)),
        };
        assert_eq!(tagged.compute_cap_tag().as_deref(), Some("sm-90"));
        let bare = VramSample {
            compute_cap: None,
            ..tagged.clone()
        };
        assert_eq!(bare.compute_cap_tag(), None);
    }

    #[test]
    fn best_fit_picks_smallest_qualifying_card() {
        use crate::mesh::peer::SelectionPolicy;
        // Idle T4 16 GB, H100 80 GB, RTX PRO 6000 96 GB.
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: vec![
                sku_sample(DeviceId::Cuda(0), 81920, 81920, "h100"),
                sku_sample(DeviceId::Cuda(1), 16384, 16384, "t4"),
                sku_sample(DeviceId::Cuda(2), 98304, 98304, "rtx-pro-6000"),
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let tokens = ["gpu".to_string()];
        let best = host.pick_devices_with_policy(&tokens, 8192, SelectionPolicy::BestFit, None);
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].device_id, DeviceId::Cuda(1));
        // The default `pick_devices` is best-fit too.
        assert_eq!(host.pick_devices(&tokens, 8192), best);
        // Max-headroom takes the roomiest card instead.
        let roomy =
            host.pick_devices_with_policy(&tokens, 8192, SelectionPolicy::MaxHeadroom, None);
        assert_eq!(roomy.len(), 1);
        assert_eq!(roomy[0].device_id, DeviceId::Cuda(2));
        // Local-first matches best-fit on one host.
        let local = host.pick_devices_with_policy(&tokens, 8192, SelectionPolicy::LocalFirst, None);
        assert_eq!(local, best);
    }

    #[test]
    fn best_fit_skips_unfitting_small_card() {
        use crate::mesh::peer::SelectionPolicy;
        // T4 nearly full (4 GB free of 16), H100 wide open.
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: vec![
                sku_sample(DeviceId::Cuda(0), 16384, 4096, "t4"),
                sku_sample(DeviceId::Cuda(1), 81920, 71680, "h100"),
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let tokens = ["gpu".to_string()];
        // Candidates filter to fitting cards BEFORE selection, so
        // the unfitting T4 never shadows the fitting H100.
        let picks = host.pick_devices_with_policy(&tokens, 8192, SelectionPolicy::BestFit, None);
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].device_id, DeviceId::Cuda(1));
    }

    #[test]
    fn sku_pin_restricts_to_matching_cards() {
        use crate::mesh::peer::SelectionPolicy;
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: vec![
                sku_sample(DeviceId::Cuda(0), 16384, 16384, "t4"),
                sku_sample(DeviceId::Cuda(1), 81920, 81920, "h100"),
                // SKU-less card: routes by VRAM, never by pin.
                VramSample {
                    id: DeviceId::Cuda(2),
                    total_mb: 24576,
                    free_mb: Some(24576),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let tokens = ["gpu".to_string()];
        let pinned =
            host.pick_devices_with_policy(&tokens, 8192, SelectionPolicy::BestFit, Some("h100"));
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].device_id, DeviceId::Cuda(1));
        // Unknown SKU: nothing matches (fail closed).
        let missing =
            host.pick_devices_with_policy(&tokens, 8192, SelectionPolicy::BestFit, Some("a100"));
        assert!(missing.is_empty());
        // Unpinned: the SKU-less card still routes by VRAM.
        let open = host.pick_devices_with_policy(&tokens, 24576, SelectionPolicy::BestFit, None);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].device_id, DeviceId::Cuda(2));
    }

    #[test]
    fn pick_ties_break_by_id_deterministically() {
        use crate::mesh::peer::SelectionPolicy;
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: vec![
                sku_sample(DeviceId::Cuda(1), 16384, 16384, "t4"),
                sku_sample(DeviceId::Cuda(0), 16384, 16384, "t4"),
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let tokens = ["gpu".to_string()];
        // Entry order must not matter: identical cards resolve to
        // the lower index under every policy.
        for policy in [
            SelectionPolicy::BestFit,
            SelectionPolicy::MaxHeadroom,
            SelectionPolicy::LocalFirst,
        ] {
            let picks = host.pick_devices_with_policy(&tokens, 8192, policy, None);
            assert_eq!(picks.len(), 1, "{policy:?}");
            assert_eq!(picks[0].device_id, DeviceId::Cuda(0), "{policy:?}");
        }
    }

    #[test]
    fn cross_vendor_final_honors_policy_with_cuda_tiebreak() {
        use crate::mesh::peer::SelectionPolicy;
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: vec![sku_sample(DeviceId::Cuda(0), 81920, 81920, "h100")],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card1".to_string()),
                total_mb: 16384,
                free_mb: Some(16384),
                product_name: None,
                gpu_sku: Some("mi210".to_string()),
                compute_cap: None,
            }],
            rocm_ordinals: vec!["card1".to_string()],
            capabilities: vec!["gpu".to_string()],
        };
        let tokens = ["gpu".to_string()];
        let best = host.pick_devices_with_policy(&tokens, 8192, SelectionPolicy::BestFit, None);
        assert_eq!(best[0].device_id, DeviceId::Rocm("card1".to_string()));
        let roomy =
            host.pick_devices_with_policy(&tokens, 8192, SelectionPolicy::MaxHeadroom, None);
        assert_eq!(roomy[0].device_id, DeviceId::Cuda(0));
        // Exact tie: CUDA wins under every policy.
        let tied = HostCapabilities {
            generic_devices: Vec::new(),
            cuda_devices: vec![sku_sample(DeviceId::Cuda(0), 16384, 16384, "t4")],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 16384,
                free_mb: Some(16384),
                product_name: None,
                gpu_sku: Some("mi210".to_string()),
                compute_cap: None,
            }],
            ..host.clone()
        };
        for policy in [
            SelectionPolicy::BestFit,
            SelectionPolicy::MaxHeadroom,
            SelectionPolicy::LocalFirst,
        ] {
            let picks = tied.pick_devices_with_policy(&tokens, 8192, policy, None);
            assert_eq!(picks[0].device_id, DeviceId::Cuda(0), "{policy:?}");
        }
    }

    #[test]
    fn sku_inventory_dedupes_sorts_and_tokenizes() {
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: vec![
                sku_sample(DeviceId::Cuda(0), 81920, 81920, "h100"),
                sku_sample(DeviceId::Cuda(1), 81920, 40960, "h100"),
                sku_sample(DeviceId::Cuda(2), 16384, 16384, "t4"),
            ],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 65536,
                free_mb: Some(65536),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_ordinals: vec!["card0".to_string()],
            capabilities: vec!["gpu".to_string()],
        };
        assert_eq!(
            host.sku_inventory(),
            vec!["h100".to_string(), "t4".to_string()]
        );
        assert_eq!(
            host.sku_tokens(),
            vec!["gpu-sku:h100".to_string(), "gpu-sku:t4".to_string()]
        );
    }

    /// Three-card CUDA host (H100 80/80, T4 16/16, RTX PRO
    /// 6000 96/96) for multi-card ranking tests.
    fn three_card_host() -> HostCapabilities {
        HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: vec![
                sku_sample(DeviceId::Cuda(0), 81920, 81920, "h100"),
                sku_sample(DeviceId::Cuda(1), 16384, 16384, "t4"),
                sku_sample(DeviceId::Cuda(2), 98304, 98304, "rtx-pro-6000"),
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        }
    }

    #[test]
    fn pick_n_takes_policy_ranked_cards() {
        use crate::mesh::peer::SelectionPolicy;
        let host = three_card_host();
        let tokens = ["cuda".to_string()];
        // Best-fit: the two smallest fitting cards, ascending.
        let best =
            host.pick_n_devices_with_policy(&tokens, 8192, 2, SelectionPolicy::BestFit, None);
        assert_eq!(
            best.iter().map(|p| &p.device_id).collect::<Vec<_>>(),
            vec![&DeviceId::Cuda(1), &DeviceId::Cuda(0)]
        );
        // Max-headroom: the two roomiest, descending.
        let roomy =
            host.pick_n_devices_with_policy(&tokens, 8192, 2, SelectionPolicy::MaxHeadroom, None);
        assert_eq!(
            roomy.iter().map(|p| &p.device_id).collect::<Vec<_>>(),
            vec![&DeviceId::Cuda(2), &DeviceId::Cuda(0)]
        );
        // Local-first matches best-fit on one host.
        let local =
            host.pick_n_devices_with_policy(&tokens, 8192, 2, SelectionPolicy::LocalFirst, None);
        assert_eq!(local, best);
    }

    #[test]
    fn pick_n_fails_closed_atomically() {
        use crate::mesh::peer::SelectionPolicy;
        let host = three_card_host();
        let tokens = ["cuda".to_string()];
        // Zero cards requested: nothing picked.
        assert!(host
            .pick_n_devices_with_policy(&tokens, 8192, 0, SelectionPolicy::BestFit, None)
            .is_empty());
        // More cards than exist: empty, never a smaller set.
        assert!(host
            .pick_n_devices_with_policy(&tokens, 8192, 4, SelectionPolicy::BestFit, None)
            .is_empty());
        // One card unfitting (16 GB card below a 32 GB floor):
        // no silent downgrade from 3 to 2.
        assert!(host
            .pick_n_devices_with_policy(&tokens, 32768, 3, SelectionPolicy::BestFit, None)
            .is_empty());
        // ...but the two fitting cards still satisfy count 2.
        let pair =
            host.pick_n_devices_with_policy(&tokens, 32768, 2, SelectionPolicy::BestFit, None);
        assert_eq!(pair.len(), 2);
    }

    #[test]
    fn pick_n_dual_vendor_takes_count_per_side() {
        use crate::mesh::peer::SelectionPolicy;
        let mut host = three_card_host();
        host.rocm_devices = vec![
            VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 65536,
                free_mb: Some(65536),
                product_name: None,
                gpu_sku: Some("mi210".to_string()),
                compute_cap: None,
            },
            VramSample {
                id: DeviceId::Rocm("card1".to_string()),
                total_mb: 65536,
                free_mb: Some(65536),
                product_name: None,
                gpu_sku: Some("mi210".to_string()),
                compute_cap: None,
            },
        ];
        let tokens = ["cuda".to_string(), "rocm".to_string()];
        // Count 2 pins two CUDA cards AND two ROCm cards.
        let picks =
            host.pick_n_devices_with_policy(&tokens, 8192, 2, SelectionPolicy::BestFit, None);
        assert_eq!(picks.len(), 4);
        assert_eq!(picks[0].device_id, DeviceId::Cuda(1));
        assert_eq!(picks[1].device_id, DeviceId::Cuda(0));
        assert_eq!(picks[2].device_id, DeviceId::Rocm("card0".to_string()));
        assert_eq!(picks[3].device_id, DeviceId::Rocm("card1".to_string()));
        // One short side fails the whole pick: ROCm has only 2.
        assert!(host
            .pick_n_devices_with_policy(&tokens, 8192, 3, SelectionPolicy::BestFit, None)
            .is_empty());
    }

    #[test]
    fn pick_n_unspecified_vendor_stays_single_sided_cuda_first() {
        use crate::mesh::peer::SelectionPolicy;
        let mut host = three_card_host();
        host.rocm_devices = vec![VramSample {
            id: DeviceId::Rocm("card0".to_string()),
            total_mb: 65536,
            free_mb: Some(65536),
            product_name: None,
            gpu_sku: Some("mi210".to_string()),
            compute_cap: None,
        }];
        let tokens = ["gpu".to_string()];
        // CUDA backs the full count: pure CUDA pair, no split.
        let picks =
            host.pick_n_devices_with_policy(&tokens, 8192, 2, SelectionPolicy::BestFit, None);
        assert_eq!(
            picks.iter().map(|p| &p.device_id).collect::<Vec<_>>(),
            vec![&DeviceId::Cuda(1), &DeviceId::Cuda(0)]
        );
        // CUDA short (only the 96 GB card clears 90 GB), ROCm
        // short too (one card): fail closed, never 1+1 split.
        assert!(host
            .pick_n_devices_with_policy(&tokens, 92160, 2, SelectionPolicy::BestFit, None)
            .is_empty());
    }

    #[test]
    fn pick_n_unspecified_vendor_falls_back_to_rocm_side() {
        use crate::mesh::peer::SelectionPolicy;
        let mut host = three_card_host();
        // CUDA cards all miss the floor; two ROCm cards clear it.
        host.cuda_devices = vec![sku_sample(DeviceId::Cuda(0), 8192, 8192, "t4")];
        host.rocm_devices = vec![
            VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 65536,
                free_mb: Some(65536),
                product_name: None,
                gpu_sku: Some("mi210".to_string()),
                compute_cap: None,
            },
            VramSample {
                id: DeviceId::Rocm("card1".to_string()),
                total_mb: 65536,
                free_mb: Some(65536),
                product_name: None,
                gpu_sku: Some("mi210".to_string()),
                compute_cap: None,
            },
        ];
        let tokens = ["gpu".to_string()];
        let picks =
            host.pick_n_devices_with_policy(&tokens, 8192, 2, SelectionPolicy::BestFit, None);
        assert_eq!(picks.len(), 2);
        assert!(picks
            .iter()
            .all(|p| matches!(p.device_id, DeviceId::Rocm(_))));
    }

    #[test]
    fn pick_n_shared_fallback_never_satisfies_count_above_one() {
        use crate::mesh::peer::SelectionPolicy;
        // Device-less UMA host (Metal): aggregate only.
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(32768),
            vram_free_mb: Some(32768),
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "metal".to_string()],
        };
        let tokens = ["gpu".to_string()];
        let one = host.pick_n_devices_with_policy(&tokens, 8192, 1, SelectionPolicy::BestFit, None);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].device_id, DeviceId::Shared);
        assert!(host
            .pick_n_devices_with_policy(&tokens, 8192, 2, SelectionPolicy::BestFit, None)
            .is_empty());
    }

    #[test]
    fn pick_n_respects_sku_pin_atomically() {
        use crate::mesh::peer::SelectionPolicy;
        let host = three_card_host();
        let tokens = ["cuda".to_string()];
        // One H100 only: count 2 pinned to h100 fails closed.
        assert!(host
            .pick_n_devices_with_policy(&tokens, 8192, 2, SelectionPolicy::BestFit, Some("h100"))
            .is_empty());
        // Two T4s would satisfy — prove the pin filters, not the
        // count, by pinning the single T4 at count 1.
        let one =
            host.pick_n_devices_with_policy(&tokens, 8192, 1, SelectionPolicy::BestFit, Some("t4"));
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].device_id, DeviceId::Cuda(1));
    }

    #[test]
    fn pick_n_count_one_matches_single_card_picker() {
        use crate::mesh::peer::SelectionPolicy;
        // The delegation refactor must not move single-card
        // behavior: every policy agrees on a mixed host.
        let mut host = three_card_host();
        host.rocm_devices = vec![VramSample {
            id: DeviceId::Rocm("card0".to_string()),
            total_mb: 65536,
            free_mb: Some(32768),
            product_name: None,
            gpu_sku: Some("mi210".to_string()),
            compute_cap: None,
        }];
        for tokens in [
            vec!["gpu".to_string()],
            vec!["cuda".to_string()],
            vec!["rocm".to_string()],
            vec!["cuda".to_string(), "rocm".to_string()],
        ] {
            for policy in [
                SelectionPolicy::BestFit,
                SelectionPolicy::MaxHeadroom,
                SelectionPolicy::LocalFirst,
            ] {
                for need in [1u64, 8192, 32768, 90000] {
                    let single = host.pick_devices_with_policy(&tokens, need, policy, None);
                    let counted = host.pick_n_devices_with_policy(&tokens, need, 1, policy, None);
                    assert_eq!(single, counted, "{tokens:?} {policy:?} need={need}");
                }
            }
        }
    }

    #[test]
    fn gpu_count_and_tokens_cover_discrete_cards_only() {
        let host = three_card_host();
        assert_eq!(host.gpu_count(), 3);
        assert_eq!(host.gpu_count_tokens(), vec!["gpu-count:3".to_string()]);
        // Bare host: no claim at all.
        let bare = HostCapabilities::default();
        assert_eq!(bare.gpu_count(), 0);
        assert!(bare.gpu_count_tokens().is_empty());
        // UMA aggregate without discrete cards: still zero.
        let uma = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(32768),
            vram_free_mb: Some(32768),
            capabilities: vec!["gpu".to_string(), "metal".to_string()],
            ..HostCapabilities::default()
        };
        assert_eq!(uma.gpu_count(), 0);
        assert!(uma.gpu_count_tokens().is_empty());
    }

    #[test]
    fn placed_picks_with_count_emits_comma_separated_env() {
        use crate::mesh::peer::SelectionPolicy;
        use std::collections::HashMap;
        let host = three_card_host();
        let tokens = ["cuda".to_string()];
        let (picks, env) = host.placed_picks_with_count(
            &HashMap::new(),
            &tokens,
            8192,
            2,
            SelectionPolicy::BestFit,
            None,
        );
        assert_eq!(picks.len(), 2);
        let visible = env
            .iter()
            .find(|(k, _)| k == "CUDA_VISIBLE_DEVICES")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(visible, "1,0");
    }

    #[test]
    fn amd_partition_parsers_cover_all_modes_and_reject_garbage() {
        use super::{
            parse_amd_compute_partition, parse_amd_memory_partition, AmdComputePartition,
            AmdMemoryPartition,
        };
        for (text, want) in [
            ("SPX", AmdComputePartition::Spx),
            ("dpx\n", AmdComputePartition::Dpx),
            ("  Qpx  ", AmdComputePartition::Qpx),
            ("cpx", AmdComputePartition::Cpx),
        ] {
            assert_eq!(parse_amd_compute_partition(text).unwrap(), want);
        }
        for (text, want) in [
            ("NPS1", AmdMemoryPartition::Nps1),
            ("nps2\n", AmdMemoryPartition::Nps2),
            ("Nps4", AmdMemoryPartition::Nps4),
        ] {
            assert_eq!(parse_amd_memory_partition(text).unwrap(), want);
        }
        assert!(parse_amd_compute_partition("TPX").is_err());
        assert!(parse_amd_compute_partition("").is_err());
        assert!(parse_amd_memory_partition("NPS8").is_err());
        assert!(parse_amd_memory_partition("SPX").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn amd_partitions_read_from_sysfs_fixture() {
        use super::{read_amd_partitions_from, AmdComputePartition, AmdMemoryPartition};
        let dir = crate::test_support::TempDir::new("vram-amd").unwrap();
        let card = dir.path().join("card1");
        std::fs::create_dir_all(&card).unwrap();
        std::fs::write(card.join("compute_partition"), "CPX\n").unwrap();
        std::fs::write(card.join("memory_partition"), "NPS4\n").unwrap();
        let (compute, memory) = read_amd_partitions_from(&card).unwrap();
        assert_eq!(compute, AmdComputePartition::Cpx);
        assert_eq!(memory, AmdMemoryPartition::Nps4);
        std::fs::write(card.join("memory_partition"), "NPS9\n").unwrap();
        assert!(read_amd_partitions_from(&card).is_err());
    }

    #[test]
    fn intel_vf_quota_check_rejects_overcommit_and_overflow() {
        use super::check_intel_vf_quotas;
        assert_eq!(
            check_intel_vf_quotas(&[4096, 4096], 1024, 16384).unwrap(),
            8192
        );
        // Exact fit passes.
        assert_eq!(check_intel_vf_quotas(&[4096], 0, 4096).unwrap(), 4096);
        // Over-commit fails closed.
        let err = check_intel_vf_quotas(&[8192, 8192], 1024, 16384).unwrap_err();
        assert!(err.contains("over-commit"), "{err}");
        // Overflow fails closed, never wraps.
        let err = check_intel_vf_quotas(&[u64::MAX], 1, u64::MAX).unwrap_err();
        assert!(err.contains("overflow"), "{err}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn intel_vf_layout_reads_numvfs_and_quotas() {
        use super::read_intel_vf_layout_from;
        let dir = crate::test_support::TempDir::new("vram-vf").unwrap();
        let pf = dir.path().join("device");
        std::fs::create_dir_all(pf.join("virtfn0")).unwrap();
        std::fs::create_dir_all(pf.join("virtfn1")).unwrap();
        std::fs::write(pf.join("sriov_numvfs"), "2\n").unwrap();
        std::fs::write(pf.join("virtfn0").join("vram_quota"), "4096\n").unwrap();
        std::fs::write(pf.join("virtfn1").join("vram_quota"), "2048\n").unwrap();
        let layout = read_intel_vf_layout_from(&pf).unwrap();
        assert_eq!(layout.num_vfs, 2);
        assert_eq!(layout.vf_quotas_mib, vec![4096, 2048]);
        // Missing quota for an enabled VF fails closed.
        std::fs::remove_file(pf.join("virtfn1").join("vram_quota")).unwrap();
        assert!(read_intel_vf_layout_from(&pf).is_err());
    }

    #[test]
    fn slice_counts_walk_mig_amd_and_xe_fixtures() {
        use super::{count_gpu_slices_from, SliceInventoryCounts};
        let dir = crate::test_support::TempDir::new("vram-slices").unwrap();
        let proc = dir.path().join("proc");
        let sys = dir.path().join("sys");
        for leaf in ["gi0/ci0", "gi0/ci1", "gi1/ci0", "giX/ci0", "notes"] {
            std::fs::create_dir_all(proc.join("capabilities/mig").join(leaf)).unwrap();
        }
        let card0 = sys.join("card0/device");
        std::fs::create_dir_all(&card0).unwrap();
        std::fs::write(card0.join("compute_partition"), "SPX\n").unwrap();
        std::fs::write(card0.join("memory_partition"), "NPS1\n").unwrap();
        let card1 = sys.join("card1/device");
        std::fs::create_dir_all(&card1).unwrap();
        std::fs::write(card1.join("sriov_numvfs"), "4\n").unwrap();
        std::fs::write(card1.join("compute_partition"), "bogus\n").unwrap();
        // Non-primary siblings share PCI `device` trees on a live
        // host: they carry valid files here but must never count.
        let render = sys.join("renderD128/device");
        std::fs::create_dir_all(&render).unwrap();
        std::fs::write(render.join("compute_partition"), "SPX\n").unwrap();
        std::fs::write(render.join("memory_partition"), "NPS1\n").unwrap();
        std::fs::write(render.join("sriov_numvfs"), "9\n").unwrap();
        let connector = sys.join("card0-DP-1/device");
        std::fs::create_dir_all(&connector).unwrap();
        std::fs::write(connector.join("sriov_numvfs"), "7\n").unwrap();
        let counts = count_gpu_slices_from(&proc, &sys);
        if cfg!(target_os = "linux") {
            assert_eq!(
                counts,
                SliceInventoryCounts {
                    mig: 3,
                    amd_partition: 1,
                    xe_vf: 4,
                }
            );
            assert!(counts.any());
        } else {
            assert_eq!(counts, SliceInventoryCounts::default());
            assert!(!counts.any());
        }
        // Missing roots fail open to zero, never error.
        assert_eq!(
            count_gpu_slices_from(
                dir.path().join("nope").as_path(),
                dir.path().join("nada").as_path()
            ),
            SliceInventoryCounts::default()
        );
    }

    #[test]
    fn mig_parsers_cover_cap_paths_and_cdi_names() {
        use super::{parse_mig_cap_gi_ci, parse_mig_device_name};
        use std::path::Path;
        assert_eq!(
            parse_mig_cap_gi_ci(Path::new(
                "/proc/driver/nvidia/capabilities/mig/gi3/ci0/access"
            )),
            Some((3, 0))
        );
        assert_eq!(
            parse_mig_cap_gi_ci(Path::new("/proc/driver/nvidia/gpus/0")),
            None
        );
        assert_eq!(parse_mig_cap_gi_ci(Path::new("/caps/mig/giX/ci0")), None);
        assert_eq!(parse_mig_device_name("3:0").unwrap(), (3, 0));
        assert_eq!(parse_mig_device_name("3-0").unwrap(), (3, 0));
        assert!(parse_mig_device_name("gi3").is_err());
        assert!(parse_mig_device_name("3:x").is_err());
        assert!(parse_mig_device_name("").is_err());
    }

    #[test]
    fn pci_dri_cdi_correlation_has_no_index_drift() {
        use super::{correlate_pci_dri_cdi, DriCard, PciGpu};
        // Input deliberately unsorted: AMD first, then NVIDIA.
        let pci = vec![
            PciGpu {
                bdf: "0000:02:00.0".to_string(),
                vendor: "amd".to_string(),
            },
            PciGpu {
                bdf: "0000:01:00.0".to_string(),
                vendor: "nvidia".to_string(),
            },
            PciGpu {
                bdf: "0000:03:00.0".to_string(),
                vendor: "nvidia".to_string(),
            },
        ];
        let dri = vec![
            DriCard {
                card: "card0".to_string(),
                render: Some("renderD128".to_string()),
                bdf: "0000:01:00.0".to_string(),
            },
            DriCard {
                card: "card9".to_string(),
                render: None,
                bdf: "0000:ff:00.0".to_string(),
            },
        ];
        let cdi = vec![
            "nvidia.com/gpu=0".to_string(),
            "nvidia.com/gpu=1".to_string(),
            "amd.com/gpu=0".to_string(),
            "bogus".to_string(),
        ];
        let out = correlate_pci_dri_cdi(&pci, &dri, &cdi);
        // BDF-sorted; NVIDIA ordinals resolve over NVIDIA slots
        // only, so the AMD card cannot shift them.
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].bdf, "0000:01:00.0");
        assert_eq!(out[0].card.as_deref(), Some("card0"));
        assert_eq!(out[0].cdi, vec!["nvidia.com/gpu=0".to_string()]);
        assert_eq!(out[1].bdf, "0000:02:00.0");
        assert_eq!(out[1].cdi, vec!["amd.com/gpu=0".to_string()]);
        assert_eq!(out[2].cdi, vec!["nvidia.com/gpu=1".to_string()]);
    }

    #[test]
    fn slice_fit_planner_enforces_headroom_profile_and_strict_gating() {
        use super::{plan_gpu_slice_fit, SliceCandidate, SliceKind, DEFAULT_SLICE_HEADROOM_MIB};
        let mig = |device: &str, vram: u64, profile: Option<&str>| SliceCandidate {
            device: device.to_string(),
            kind: SliceKind::Mig { gi: 0, ci: 0 },
            vram_mib: vram,
            isolated: true,
            profile: profile.map(str::to_string),
        };
        let soft = SliceCandidate {
            device: "cuda:9".to_string(),
            kind: SliceKind::WholeDevice { dmem_walled: false },
            vram_mib: 81920,
            isolated: false,
            profile: None,
        };
        let slices = vec![
            mig("cuda:0", 5120, Some("1g.5gb")),
            mig("cuda:1", 10240, Some("2g.10gb")),
            soft.clone(),
        ];
        // Best fit: smallest slice holding request + headroom.
        let fit =
            plan_gpu_slice_fit(4096, None, DEFAULT_SLICE_HEADROOM_MIB, false, &slices).unwrap();
        assert_eq!(fit.device, "cuda:0");
        // Headroom rejects slices that fit the request alone:
        // 5120 - 512 < 4608 + ... request 4609 needs 5121.
        let err = plan_gpu_slice_fit(
            4609,
            Some("1g.5gb"),
            DEFAULT_SLICE_HEADROOM_MIB,
            false,
            &slices,
        )
        .unwrap_err();
        assert!(err.contains("no hardware slice fits"), "{err}");
        // Profile pin selects exactly.
        let fit = plan_gpu_slice_fit(4096, Some("2g.10gb"), 0, false, &slices).unwrap();
        assert_eq!(fit.device, "cuda:1");
        // Strict gating: an all-soft inventory fails closed with
        // the advisory hint, then passes with advisory_ok.
        let err =
            plan_gpu_slice_fit(1024, None, 0, false, std::slice::from_ref(&soft)).unwrap_err();
        assert!(err.contains("advisory_ok"), "{err}");
        let fit = plan_gpu_slice_fit(1024, None, 0, true, std::slice::from_ref(&soft)).unwrap();
        assert_eq!(fit.device, "cuda:9");
        // Overflow-safe request math.
        assert!(plan_gpu_slice_fit(u64::MAX, None, 1, true, &[]).is_err());
    }

    #[test]
    fn slice_inventory_sorts_deterministically() {
        use super::{GpuSliceInventory, SliceCandidate, SliceKind};
        let inv = GpuSliceInventory::new()
            .push(SliceCandidate {
                device: "cuda:1".to_string(),
                kind: SliceKind::WholeDevice { dmem_walled: true },
                vram_mib: 1024,
                isolated: true,
                profile: None,
            })
            .push(SliceCandidate {
                device: "cuda:0".to_string(),
                kind: SliceKind::Mig { gi: 0, ci: 1 },
                vram_mib: 2048,
                isolated: true,
                profile: None,
            });
        let sorted = inv.sorted();
        assert_eq!(sorted[0].device, "cuda:0");
        assert_eq!(sorted[1].device, "cuda:1");
    }

    #[test]
    fn driver_model_labels_authority() {
        use super::{parse_gpu_driver_model, GpuDriverModel};
        assert_eq!(parse_gpu_driver_model("TCC"), GpuDriverModel::Tcc);
        assert_eq!(parse_gpu_driver_model("wddm\n"), GpuDriverModel::Wddm);
        assert_eq!(parse_gpu_driver_model(""), GpuDriverModel::Unknown);
        assert_eq!(parse_gpu_driver_model("banana"), GpuDriverModel::Unknown);
        assert!(GpuDriverModel::Tcc.is_vram_authoritative());
        assert!(!GpuDriverModel::Wddm.is_vram_authoritative());
        assert!(!GpuDriverModel::Unknown.is_vram_authoritative());
    }
}

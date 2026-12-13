//! OCI CDI (Container Device Interface) discovery, selection,
//! and verification for GPU isolation: zero-dependency JSON
//! parsing, vendor-agnostic kind matching (any validated vendor),
//! device-node verification that never follows symlinks, and
//! fail-closed hook/mount policy. Selected devices feed
//! [`OciBundleSpec::with_devices`](super::OciBundleSpec::with_devices).

use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{OciHook, OciLinuxDevice, OciMount};

/// Default CDI spec search roots (overridable per launch via
/// [`CDI search dirs`](super::ContainerLaunch::cdi_dirs)).
pub const DEFAULT_CDI_DIRS: [&str; 2] = ["/etc/cdi", "/var/run/cdi"];

/// True for accepted CDI `kind` values: exactly
/// `<vendor>/<class>` on a single `/`, a well-formed vendor
/// domain, and class `gpu`, `mig`, or `accel` for ANY vendor
/// (NVIDIA, AMD, Intel, and future GPU/accelerator vendors),
/// plus `i915` and `xe` only for `gpu.intel.com` (real Linux
/// Intel specs). Malformed kinds and unknown classes fail
/// closed. Vendor allowlisting is a routing concern, not a
/// security boundary: node, mount, env, and hook gates below
/// still verify every selected device.
fn is_accepted_kind(kind: &str) -> bool {
    let Some((vendor, class)) = kind.split_once('/') else {
        return false;
    };
    if class.contains('/') {
        return false;
    }
    if !is_valid_vendor(vendor) {
        return false;
    }
    match class {
        "gpu" | "mig" | "accel" => true,
        "i915" | "xe" => vendor == "gpu.intel.com",
        _ => false,
    }
}

/// True for well-formed vendor domains: non-empty, at most 128
/// bytes, lowercase ASCII `[a-z0-9][a-z0-9.-]*[a-z0-9]` (a
/// lone byte must be alnum). Rejects whitespace, uppercase,
/// `..`, leading/trailing `.`/`-`, and extra slashes (a slash
/// never reaches here — [`is_accepted_kind`] splits first).
fn is_valid_vendor(vendor: &str) -> bool {
    fn alnum(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }
    let bytes = vendor.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if bytes.len() == 1 {
        return alnum(bytes[0]);
    }
    if !alnum(bytes[0]) || !alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    if vendor.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|byte| alnum(*byte) || *byte == b'.' || *byte == b'-')
}

/// Vendor part of `kind` (`None` unless exactly
/// `<vendor>/<class>` on a single `/`).
fn kind_vendor(kind: &str) -> Option<&str> {
    let (vendor, class) = kind.split_once('/')?;
    if class.contains('/') {
        return None;
    }
    Some(vendor)
}

/// Deterministic vendor scan order: pinned known vendors
/// first (`nvidia.com`, `amd.com`, `intel.com`,
/// `gpu.intel.com`), then every other validated vendor domain
/// discovered in `specs`, lexicographic. Only accepted-kind
/// specs contribute, so a malformed spec can never inject an
/// ordering entry.
fn ordered_vendors(specs: &[CdiSpec]) -> Vec<String> {
    const PINNED: [&str; 4] = ["nvidia.com", "amd.com", "intel.com", "gpu.intel.com"];
    let mut seen: Vec<String> = Vec::new();
    for spec in specs {
        if !is_accepted_kind(&spec.kind) {
            continue;
        }
        if let Some(vendor) = kind_vendor(&spec.kind) {
            if !seen.iter().any(|known| known == vendor) {
                seen.push(vendor.to_string());
            }
        }
    }
    let mut out: Vec<String> = PINNED
        .iter()
        .filter(|pinned| seen.iter().any(|vendor| vendor == **pinned))
        .map(|pinned| pinned.to_string())
        .collect();
    let mut rest: Vec<String> = seen
        .into_iter()
        .filter(|vendor| !PINNED.contains(&vendor.as_str()))
        .collect();
    rest.sort();
    out.extend(rest);
    out
}

/// CDI spec file subset (`cdiVersion`, `kind`, `devices`, plus
/// optional top-level `containerEdits` applied once per spec that
/// contributes a selected device).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdiSpecFile {
    /// Schema version (parsed, informational: unknown versions
    /// still parse since only the stable subset below is read).
    #[allow(dead_code)]
    cdi_version: String,
    kind: String,
    #[serde(default)]
    devices: Vec<CdiDevice>,
    #[serde(default)]
    container_edits: CdiEdits,
}

/// One CDI device entry: a name plus its container edits.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdiDevice {
    pub name: String,
    pub container_edits: CdiEdits,
}

/// Container edits attached to a device (or spec-wide): device
/// nodes, bind mounts, env, and hooks. Hooks stay untyped
/// (`serde_json::Value`) at parse so malformed entries fail
/// closed at selection with the spec named (see
/// [`validate_and_convert_hooks`]), never skipped silently.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdiEdits {
    #[serde(default)]
    pub device_nodes: Vec<CdiDeviceNode>,
    #[serde(default)]
    pub mounts: Vec<CdiMount>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub hooks: Vec<serde_json::Value>,
}

/// One CDI hook entry (the CDI-spec `containerEdits.hooks`
/// shape: `hookName`, `path`, optional `args`/`env`/`timeout`).
/// Converted per-hook from the untyped parse above, so a
/// non-conforming entry reports the offending spec instead of
/// failing the whole discovery load.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdiHook {
    pub hook_name: String,
    pub path: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub timeout: Option<i64>,
}

/// One CDI device node: container `path`, optional host override
/// and expected node identity (absent identity is read live from
/// the verified node and pinned into the emitted OCI rule).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdiDeviceNode {
    pub path: String,
    #[serde(default)]
    pub host_path: Option<String>,
    #[serde(rename = "type", default)]
    pub node_type: Option<String>,
    #[serde(default)]
    pub major: Option<i64>,
    #[serde(default)]
    pub minor: Option<i64>,
}

/// One CDI bind mount: host source plus container destination.
/// Options pass through verbatim (defaulting to `rbind` when the
/// spec states none — an optionless bind is not a bind).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdiMount {
    pub host_path: String,
    pub path: String,
    #[serde(default)]
    pub options: Vec<String>,
}

/// Verified selection: OCI device entries plus the bind mounts,
/// env, and validated hooks the CDI specs contributed for
/// exactly these devices.
#[derive(Debug, Clone, Default)]
pub struct CdiSelection {
    pub devices: Vec<OciLinuxDevice>,
    pub mounts: Vec<OciMount>,
    pub env: Vec<String>,
    /// Validated `createContainer` hooks (empty unless the
    /// selected specs carried allowlisted hooks).
    pub hooks: Vec<OciHook>,
}

/// Load every `*.json` CDI spec under `dirs` (sorted for
/// determinism). Missing directories skip silently (stock hosts
/// have no `/etc/cdi`); unreadable or malformed files fail
/// closed — a corrupt spec must never be silently ignored.
pub fn discover_cdi_specs(dirs: &[PathBuf]) -> Result<Vec<CdiSpec>, String> {
    let mut specs = Vec::new();
    for dir in dirs {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect();
        files.sort();
        for file in files {
            let bytes = std::fs::read(&file)
                .map_err(|e| format!("CDI spec '{}' unreadable: {e}", file.display()))?;
            specs.push(parse_cdi_spec_bytes(&file, &bytes)?);
        }
    }
    Ok(specs)
}

/// A parsed CDI spec file plus its origin path (for diagnostics).
#[derive(Debug, Clone)]
pub struct CdiSpec {
    /// Source file (naming the offender in every error below).
    pub path: PathBuf,
    /// CDI `kind` (`<vendor>/<class>`).
    pub kind: String,
    /// Named devices in file order.
    pub devices: Vec<CdiDevice>,
    /// Spec-wide edits applied once when any device in this spec
    /// is selected (not once per device).
    pub base_edits: CdiEdits,
}

/// Parse one CDI spec from memory. `path` is only the diagnostic
/// name attached to a malformed file; nothing is read from disk.
pub fn parse_cdi_spec_bytes(path: &Path, bytes: &[u8]) -> Result<CdiSpec, String> {
    let parsed: CdiSpecFile = serde_json::from_slice(bytes)
        .map_err(|e| format!("CDI spec '{}' malformed: {e}", path.display()))?;
    Ok(CdiSpec {
        path: path.to_path_buf(),
        kind: parsed.kind,
        devices: parsed.devices,
        base_edits: parsed.container_edits,
    })
}

/// Select `device_ids` from `specs` for one `vendor` (any
/// validated vendor domain, matched exactly) and verify
/// every device node against the live host. `"all"` selects every
/// device in every matching-kind spec; anything else must name an
/// existing device exactly. Unknown/other-vendor kinds skip;
/// missing devices, non-allowlisted hooks, symlinked nodes,
/// identity mismatches, and sensitive bind mounts all fail
/// closed with the offending spec path attached.
pub fn select_cdi_devices(
    specs: &[CdiSpec],
    vendor: &str,
    device_ids: &[String],
) -> Result<CdiSelection, String> {
    select_cdi_devices_filtered(specs, vendor, device_ids, None)
}

fn select_cdi_devices_filtered(
    specs: &[CdiSpec],
    vendor: &str,
    device_ids: &[String],
    exact_kind: Option<&str>,
) -> Result<CdiSelection, String> {
    let mut selection = CdiSelection::default();
    let select_all = device_ids.iter().any(|id| id == "all");
    let mut wanted: Vec<&str> = device_ids
        .iter()
        .filter(|id| id.as_str() != "all")
        .map(String::as_str)
        .collect();
    for spec in specs {
        // Unknown or other-vendor kinds skip: third-party specs
        // sharing the directories must never break this
        // selection (a typo'd kind surfaces as a missing-device
        // error below — still fail-closed).
        if !is_accepted_kind(&spec.kind) || kind_vendor(&spec.kind) != Some(vendor) {
            continue;
        }
        if exact_kind.is_some_and(|kind| spec.kind != kind) {
            continue;
        }
        let mut taken: Vec<&CdiDevice> = Vec::new();
        for device in &spec.devices {
            let take = select_all || {
                if let Some(at) = wanted.iter().position(|id| **id == device.name) {
                    wanted.swap_remove(at);
                    true
                } else {
                    false
                }
            };
            if !take {
                continue;
            }
            taken.push(device);
        }
        if taken.is_empty() {
            continue;
        }
        // Base edits once per contributing spec. Per-device
        // application duplicated shared mounts and env for every
        // GPU in the file. Hooks validate inside `apply_edits`
        // (allowlisted `nvidia-cdi-hook` entries convert, anything
        // else fails the selection closed).
        apply_edits(&spec.path, &spec.kind, &spec.base_edits, &mut selection)?;
        for device in taken {
            apply_edits(
                &spec.path,
                &spec.kind,
                &device.container_edits,
                &mut selection,
            )?;
        }
    }
    if !wanted.is_empty() {
        return Err(format!(
            "CDI devices not found for vendor '{vendor}': {}",
            wanted.join(", ")
        ));
    }
    dedup_selection(&mut selection);
    Ok(selection)
}

/// Select requested GPU devices across vendors: `"all"` takes
/// every device in every accepted-kind spec; `kind=name`
/// (CDI-CLI syntax, e.g. `nvidia.com/gpu=0`) selects exactly that
/// `kind` (a MIG id does not match a GPU named the same); a
/// bare name resolves against the first vendor whose specs
/// contain it (pinned vendors `nvidia.com`, `amd.com`,
/// `intel.com`, `gpu.intel.com` in order, then discovered
/// vendors lexicographic — deterministic; slash-bearing MIG
/// names stay bare since only `=` splits).
/// Unknown names fail closed; verification failures propagate
/// (never fall through to another vendor — a selected device
/// that fails to verify is an error, not a miss).
pub fn select_requested(specs: &[CdiSpec], requests: &[String]) -> Result<CdiSelection, String> {
    let mut merged = CdiSelection::default();
    for request in requests {
        if request == "all" {
            for vendor in ordered_vendors(specs) {
                let one = select_cdi_devices(specs, &vendor, std::slice::from_ref(request))?;
                merged.devices.extend(one.devices);
                merged.mounts.extend(one.mounts);
                merged.env.extend(one.env);
                merged.hooks.extend(one.hooks);
            }
            continue;
        }
        let (vendor, name, exact_kind) = match request.split_once('=') {
            Some((kind, name)) => {
                if !is_accepted_kind(kind) {
                    return Err(format!("CDI kind '{kind}' is not accepted"));
                }
                let Some(vendor) = kind_vendor(kind) else {
                    return Err(format!("CDI kind '{kind}' is not accepted"));
                };
                (vendor.to_string(), name.to_string(), Some(kind))
            }
            None => match find_device_vendor(specs, request) {
                Some(vendor) => (vendor, request.clone(), None),
                None => {
                    return Err(format!(
                        "CDI device '{request}' not found in any accepted spec"
                    ))
                }
            },
        };
        let one =
            select_cdi_devices_filtered(specs, &vendor, std::slice::from_ref(&name), exact_kind)?;
        merged.devices.extend(one.devices);
        merged.mounts.extend(one.mounts);
        merged.env.extend(one.env);
        merged.hooks.extend(one.hooks);
    }
    // A repeated request (`0` and `nvidia.com/gpu=0`) must not
    // emit the device twice. Env stays as selected; `merge_env_once`
    // is the key-replacement authority.
    dedup_selection(&mut merged);
    Ok(merged)
}

/// One NVIDIA MIG slice enumerated from CDI: GPU/compute
/// instance ids plus the qualified device name. VRAM is NOT
/// carried (CDI names no sizes) — callers join sizes from
/// NVML/capability telemetry before planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigSliceRef {
    pub gi: u32,
    pub ci: u32,
    pub cdi_name: String,
}

impl MigSliceRef {
    /// Build the schedulable candidate once telemetry supplies
    /// the slice VRAM. MIG slices are always hardware-isolated.
    pub fn to_candidate(
        &self,
        device: &str,
        vram_mib: u64,
    ) -> runner_core::governor::vram::SliceCandidate {
        runner_core::governor::vram::SliceCandidate {
            device: device.to_string(),
            kind: runner_core::governor::vram::SliceKind::Mig {
                gi: self.gi,
                ci: self.ci,
            },
            vram_mib,
            isolated: true,
            profile: None,
        }
    }
}

/// Re-verify CDI-selected device nodes at bundle
/// construction: re-reads each live major:minor pair from its
/// recorded host node (dynamic `nvidia-caps`/VF nodes can
/// vanish or renumber between selection and build),
/// preserving the container path and mode/ownership.
/// Vanished nodes, non-device paths, changed types, and
/// invalid major/minor fail closed. Entries without a
/// recorded host path fall back to `path` (legacy and
/// deserialized bundles predate host tracking).
pub fn refresh_cdi_devices(devices: &[OciLinuxDevice]) -> Result<Vec<OciLinuxDevice>, String> {
    let mut out = Vec::with_capacity(devices.len());
    for device in devices {
        if device.device_type != "c" && device.device_type != "b" {
            return Err(format!(
                "device '{}' has invalid type '{}'",
                device.path, device.device_type
            ));
        }
        let host = device.host_path.as_deref().unwrap_or(&device.path);
        let (live_type, major, minor) = verify_device_node(Path::new(host), None, None, None)
            .map_err(|e| {
                format!(
                    "device '{}' (host '{}') failed re-verification: {e}",
                    device.path, host
                )
            })?;
        if major < 0 || minor < 0 {
            return Err(format!(
                "device '{}' has invalid major:minor {major}:{minor}",
                device.path
            ));
        }
        let live = live_type.to_string();
        if live != device.device_type {
            return Err(format!(
                "device '{}' changed type {} -> {live}",
                device.path, device.device_type
            ));
        }
        out.push(OciLinuxDevice {
            path: device.path.clone(),
            device_type: device.device_type.clone(),
            major,
            minor,
            file_mode: device.file_mode,
            uid: device.uid,
            gid: device.gid,
            host_path: device.host_path.clone(),
        });
    }
    Ok(out)
}

/// Refuse `LD_PRELOAD` injections from CDI-selected env: a
/// preload hook would run library code in every container
/// process. There is no operator allowlist in this release,
/// so any occurrence fails closed (mirrors the hook-env deny
/// list).
pub fn reject_ld_preload_env(env: &[String]) -> Result<(), String> {
    for entry in env {
        let key = entry.split('=').next().unwrap_or("").trim();
        if key == "LD_PRELOAD" {
            return Err("CDI env refuses LD_PRELOAD injection (unsafe preload hook)".to_string());
        }
    }
    Ok(())
}

/// Enumerate MIG slices from accepted `*/mig` CDI specs, in
/// spec order. Malformed device names fail closed with the
/// offending spec attached (never skipped: a half-read MIG
/// inventory would mis-plan placements).
pub fn mig_slices_from_specs(specs: &[CdiSpec]) -> Result<Vec<MigSliceRef>, String> {
    let mut out = Vec::new();
    for spec in specs {
        if !is_accepted_kind(&spec.kind) {
            continue;
        }
        let is_mig = spec
            .kind
            .split_once('/')
            .is_some_and(|(_, class)| class == "mig");
        if !is_mig {
            continue;
        }
        for device in &spec.devices {
            let (gi, ci) = runner_core::governor::vram::parse_mig_device_name(&device.name)
                .map_err(|e| format!("CDI spec '{}': {e}", spec.path.display()))?;
            out.push(MigSliceRef {
                gi,
                ci,
                cdi_name: format!("{}={}", spec.kind, device.name),
            });
        }
    }
    Ok(out)
}

/// Vendor owning `name` in accepted-kind specs, in
/// [`ordered_vendors`] order (pinned vendors first, then
/// discovered vendors lexicographic — deterministic).
fn find_device_vendor(specs: &[CdiSpec], name: &str) -> Option<String> {
    for vendor in ordered_vendors(specs) {
        let owned = specs.iter().any(|spec| {
            is_accepted_kind(&spec.kind)
                && kind_vendor(&spec.kind) == Some(vendor.as_str())
                && spec.devices.iter().any(|device| device.name == name)
        });
        if owned {
            return Some(vendor);
        }
    }
    None
}

/// CDI kinds whose hooks may validate: NVIDIA GPU + MIG.
/// Every other kind (including `amd.com/gpu`) with hooks still
/// fails closed.
const HOOKED_KINDS: [&str; 2] = ["nvidia.com/gpu", "nvidia.com/mig"];

/// The only OCI lifecycle stage hooks may attach to. NVIDIA's
/// `create-symlinks`, `enable-cuda-compat`, and `update-ldcache`
/// hooks all generate as `createContainer`; everything else
/// (`createRuntime`, `startContainer`, `poststart`, `poststop`,
/// `prestart`, customs) fails closed.
const HOOK_NAME_CREATE_CONTAINER: &str = "createContainer";

/// The only hook binary basename: NVIDIA's `nvidia-cdi-hook`
/// (default `/usr/bin/nvidia-cdi-hook`).
const HOOK_BINARY_NAME: &str = "nvidia-cdi-hook";

/// Host directories the hook binary may live in.
const HOOK_BINARY_DIRS: [&str; 2] = ["/usr/bin", "/usr/local/bin"];

/// Audited `nvidia-cdi-hook` subcommands: the classic four. Newer
/// subcommands (`disable-device-node-modification`,
/// `update-application-profile`, `apply-cuda-memory-limits`)
/// fail closed until audited.
const HOOK_SUBCOMMANDS: [&str; 4] = [
    "update-ldcache",
    "create-symlinks",
    "enable-cuda-compat",
    "chmod",
];

/// Hook env names that are never allowed: loader honored, so a
/// spec injecting them would hijack the hook process (and, via
/// `PATH`, its child lookups).
const HOOK_DENIED_ENV: [&str; 3] = ["LD_PRELOAD", "LD_LIBRARY_PATH", "PATH"];

/// Verify one hook binary path: absolute, basename exactly
/// `nvidia-cdi-hook`, an existing non-symlink regular file, and
/// resolving (post-canonicalization, so `/usr/bin/../etc/...`
/// tricks collapse first) directly inside `/usr/bin` or
/// `/usr/local/bin`.
pub fn verify_hook_binary_path(path: &Path) -> Result<PathBuf, String> {
    verify_hook_binary_path_in(path, &HOOK_BINARY_DIRS)
}

/// [`verify_hook_binary_path`] against injectable directories
/// (unit tests point this at a temp dir; production passes
/// [`HOOK_BINARY_DIRS`]).
fn verify_hook_binary_path_in(path: &Path, dirs: &[&str]) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("hook path '{}' is not absolute", path.display()));
    }
    if path.file_name().is_none_or(|name| name != HOOK_BINARY_NAME) {
        return Err(format!(
            "hook binary '{}' is not '{HOOK_BINARY_NAME}'",
            path.display()
        ));
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("hook binary '{}' unreadable: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "hook binary '{}' is a symlink, refusing",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "hook binary '{}' is not a regular file",
            path.display()
        ));
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|e| format!("hook binary '{}' does not resolve: {e}", path.display()))?;
    // Allowed dirs canonicalize too (temp dirs on macOS live
    // under symlinked `/var`), with a raw fallback when a dir
    // is missing.
    let canonical_dirs: Vec<PathBuf> = dirs
        .iter()
        .map(|dir| std::fs::canonicalize(dir).unwrap_or_else(|_| PathBuf::from(dir)))
        .collect();
    let placed = canonical.parent().is_some_and(|parent| {
        canonical_dirs.iter().any(|dir| parent == dir)
            && canonical
                .file_name()
                .is_some_and(|name| name == HOOK_BINARY_NAME)
    });
    if !placed {
        return Err(format!(
            "hook binary '{}' is outside the allowed hook directories",
            path.display()
        ));
    }
    Ok(canonical)
}

/// Validate one edit set's hooks against the audited
/// `nvidia-ctk` allowlist and convert the survivors to OCI
/// hooks. Empty edits convert to nothing; anything else must
/// pass every gate — NVIDIA GPU/MIG kind, `createContainer`
/// stage, verified `nvidia-cdi-hook` binary, allowlisted
/// subcommand with safe args, clean env, positive timeout — or
/// the selection fails closed naming the spec. `verify_path`
/// injects the binary check (production passes
/// [`verify_hook_binary_path`]; tests pass a temp-dir verifier).
pub fn validate_and_convert_hooks(
    spec_path: &Path,
    kind: &str,
    edits: &CdiEdits,
    verify_path: impl Fn(&Path) -> Result<PathBuf, String>,
) -> Result<Vec<OciHook>, String> {
    if edits.hooks.is_empty() {
        return Ok(Vec::new());
    }
    if !HOOKED_KINDS.contains(&kind) {
        return Err(format!(
            "CDI spec '{}' (kind '{kind}') declares hooks: only nvidia.com/gpu and nvidia.com/mig hooks validate",
            spec_path.display()
        ));
    }
    edits
        .hooks
        .iter()
        .map(|raw| {
            let hook: CdiHook = serde_json::from_value(raw.clone()).map_err(|e| {
                format!(
                    "CDI spec '{}' declares an invalid hook entry: {e}",
                    spec_path.display()
                )
            })?;
            convert_hook(spec_path, &hook, &verify_path)
        })
        .collect()
}

/// Convert one typed hook entry: stage, binary, args, env, and
/// timeout checks in order, each failing closed with the spec
/// named and `hook` in the message.
fn convert_hook(
    spec_path: &Path,
    hook: &CdiHook,
    verify_path: impl Fn(&Path) -> Result<PathBuf, String>,
) -> Result<OciHook, String> {
    if hook.hook_name != HOOK_NAME_CREATE_CONTAINER {
        return Err(format!(
            "CDI spec '{}' declares hook '{}': only 'createContainer' hooks validate",
            spec_path.display(),
            hook.hook_name
        ));
    }
    let binary = verify_path(Path::new(&hook.path)).map_err(|e| {
        format!(
            "CDI spec '{}' declares an unsafe hook: {e}",
            spec_path.display()
        )
    })?;
    validate_hook_args(spec_path, &hook.args)?;
    validate_hook_env(spec_path, &hook.env)?;
    if hook.timeout.is_some_and(|timeout| timeout <= 0) {
        return Err(format!(
            "CDI spec '{}' declares a hook with a non-positive timeout",
            spec_path.display()
        ));
    }
    let path = binary.into_os_string().into_string().map_err(|_| {
        format!(
            "CDI spec '{}' declares a hook with a non-UTF-8 path",
            spec_path.display()
        )
    })?;
    Ok(OciHook {
        path,
        args: hook.args.clone(),
        env: hook.env.clone(),
        timeout: hook.timeout,
    })
}

/// Validate hook argv: argv0 is the `nvidia-cdi-hook` basename
/// (what `nvidia-ctk` generates), argv1 is an allowlisted
/// subcommand, and the rest follow that subcommand's generated
/// shape with safe path tokens (no shell wrappers, no `..`).
fn validate_hook_args(spec_path: &Path, args: &[String]) -> Result<(), String> {
    let err = |why: &str| {
        format!(
            "CDI spec '{}' declares an unsafe hook ({why})",
            spec_path.display()
        )
    };
    let mut tokens = args.iter();
    if !tokens.next().is_some_and(|argv0| argv0 == HOOK_BINARY_NAME) {
        return Err(err("argv0 must be 'nvidia-cdi-hook'"));
    }
    let subcommand = tokens
        .next()
        .map(String::as_str)
        .filter(|name| HOOK_SUBCOMMANDS.contains(name));
    let Some(subcommand) = subcommand else {
        return Err(err("unknown hook subcommand"));
    };
    let rest: Vec<&str> = tokens.map(String::as_str).collect();
    match subcommand {
        "update-ldcache" => validate_hook_flag_pairs(&rest, &["--folder", "--ldconfig-path"], &err),
        "create-symlinks" => validate_hook_flag_pairs(&rest, &["--link"], &err),
        "chmod" => {
            // Real `nvidia-cdi-hook chmod` takes `--mode <octal>`
            // and/or `--path <dir>` (space or `=` form), plus
            // bare paths, in any order: every value validates,
            // and anything option-shaped but unknown refuses via
            // the path rule's leading-dash check.
            let mut index = 0;
            while index < rest.len() {
                let token = rest[index];
                if token == "--mode" || token == "--path" {
                    let value = rest
                        .get(index + 1)
                        .ok_or_else(|| err("chmod hook flag without a value"))?;
                    if token == "--mode" {
                        validate_hook_octal_mode(value).map_err(&err)?;
                    } else {
                        validate_hook_path_token(value).map_err(&err)?;
                    }
                    index += 2;
                } else if let Some(mode) = token.strip_prefix("--mode=") {
                    validate_hook_octal_mode(mode).map_err(&err)?;
                    index += 1;
                } else if let Some(path) = token.strip_prefix("--path=") {
                    validate_hook_path_token(path).map_err(&err)?;
                    index += 1;
                } else {
                    validate_hook_path_token(token).map_err(&err)?;
                    index += 1;
                }
            }
            Ok(())
        }
        "enable-cuda-compat" => {
            // Zero args, or exactly one `--host-driver-version`
            // (space or `=` form) with a strict dotted version.
            if rest.is_empty() {
                return Ok(());
            }
            let version = if rest.len() == 1 {
                rest[0]
                    .strip_prefix("--host-driver-version=")
                    .ok_or_else(|| {
                        err("enable-cuda-compat hook takes a driver version or nothing")
                    })?
            } else if rest.len() == 2 && rest[0] == "--host-driver-version" {
                rest[1]
            } else {
                return Err(err(
                    "enable-cuda-compat hook takes a driver version or nothing",
                ));
            };
            validate_hook_driver_version(version).map_err(&err)
        }
        _ => Err(err("unknown hook subcommand")),
    }
}

/// Validate `--flag <value>` pairs: flags from the
/// subcommand's generated set, values safe path tokens. A
/// missing value, an unknown flag, or a value smuggling a
/// leading dash fails closed.
fn validate_hook_flag_pairs(
    rest: &[&str],
    flags: &[&str],
    err: &dyn Fn(&str) -> String,
) -> Result<(), String> {
    let mut index = 0;
    while index < rest.len() {
        let flag = rest[index];
        if !flags.contains(&flag) {
            return Err(err("unknown hook flag"));
        }
        let value = rest
            .get(index + 1)
            .ok_or_else(|| err("hook flag without a value"))?;
        validate_hook_path_token(value).map_err(err)?;
        index += 2;
    }
    Ok(())
}

/// One hook path-ish token (flag value, bare path, or `--link`
/// spec): non-empty, never option-shaped (no flag smuggling),
/// no `..` component, and no shell metacharacters, whitespace,
/// or controls. Colons stay legal (`--link` specs join source
/// and target with `::`).
fn validate_hook_path_token(token: &str) -> Result<(), &'static str> {
    if token.is_empty() {
        return Err("empty hook path");
    }
    if token.starts_with('-') {
        return Err("unexpected hook flag");
    }
    if token.split('/').any(|component| component == "..") {
        return Err("'..' in hook path");
    }
    let hostile = token.bytes().any(|b| {
        b.is_ascii_control()
            || b == b' '
            || matches!(
                b,
                b'"' | b'\''
                    | b'`'
                    | b';'
                    | b'|'
                    | b'&'
                    | b'$'
                    | b'<'
                    | b'>'
                    | b'('
                    | b')'
                    | b'{'
                    | b'}'
                    | b'['
                    | b']'
                    | b'!'
                    | b'*'
                    | b'?'
                    | b'~'
                    | b'#'
                    | b'%'
                    | b'='
                    | b'^'
                    | b'\\'
            )
    });
    if hostile {
        return Err("unsafe characters in hook path");
    }
    Ok(())
}

/// One `chmod` hook mode: 1–4 octal digits (`755`, `0755`).
/// Anything else (empty, long, non-octal) refuses — the value
/// reaches a real chmod call, so only real modes pass.
fn validate_hook_octal_mode(mode: &str) -> Result<(), &'static str> {
    if mode.is_empty() || mode.len() > 4 || !mode.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err("chmod hook mode must be octal digits");
    }
    Ok(())
}

/// One `enable-cuda-compat` driver version (`570.133.20`):
/// non-empty ASCII digits and single dots only — no
/// leading/trailing dot, no `..`, nothing else. Anything weaker
/// could smuggle hook arguments through the version string.
fn validate_hook_driver_version(version: &str) -> Result<(), &'static str> {
    if version.is_empty()
        || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || version.starts_with('.')
        || version.ends_with('.')
        || version.contains("..")
    {
        return Err("malformed hook driver version");
    }
    Ok(())
}

/// Validate hook env: every entry is `NAME=value`, and loader-
/// honored names (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `PATH`) are
/// refused. Benign generated entries (`NVIDIA_CTK_DEBUG=...`)
/// pass through.
fn validate_hook_env(spec_path: &Path, env: &[String]) -> Result<(), String> {
    for entry in env {
        let name = entry.split('=').next().unwrap_or("");
        if name.is_empty() || !entry.contains('=') {
            return Err(format!(
                "CDI spec '{}' declares a hook with malformed env",
                spec_path.display()
            ));
        }
        if HOOK_DENIED_ENV.contains(&name) {
            return Err(format!(
                "CDI spec '{}' declares a hook injecting '{name}'",
                spec_path.display()
            ));
        }
    }
    Ok(())
}

/// Drop device nodes, mounts, and hooks already present.
/// Identity is path + type + major + minor for nodes,
/// destination + source + options for mounts, and path + args +
/// env for hooks. First occurrence wins. Env is left intact.
fn dedup_selection(selection: &mut CdiSelection) {
    let mut devices = Vec::with_capacity(selection.devices.len());
    for device in selection.devices.drain(..) {
        let seen = devices.iter().any(|existing: &OciLinuxDevice| {
            existing.path == device.path
                && existing.device_type == device.device_type
                && existing.major == device.major
                && existing.minor == device.minor
        });
        if !seen {
            devices.push(device);
        }
    }
    selection.devices = devices;
    let mut mounts = Vec::with_capacity(selection.mounts.len());
    for mount in selection.mounts.drain(..) {
        let seen = mounts.iter().any(|existing: &OciMount| {
            existing.destination == mount.destination
                && existing.source == mount.source
                && existing.options == mount.options
        });
        if !seen {
            mounts.push(mount);
        }
    }
    selection.mounts = mounts;
    let mut hooks = Vec::with_capacity(selection.hooks.len());
    for hook in selection.hooks.drain(..) {
        let seen = hooks.iter().any(|existing: &OciHook| {
            existing.path == hook.path && existing.args == hook.args && existing.env == hook.env
        });
        if !seen {
            hooks.push(hook);
        }
    }
    selection.hooks = hooks;
}

/// Fold one edit set into the selection: verified device nodes,
/// policy-checked bind mounts, env passthrough, and allowlisted
/// hooks (anything else fails closed).
fn apply_edits(
    spec_path: &Path,
    kind: &str,
    edits: &CdiEdits,
    selection: &mut CdiSelection,
) -> Result<(), String> {
    for node in &edits.device_nodes {
        let host = node.host_path.as_deref().unwrap_or(&node.path);
        let expect_type = match node.node_type.as_deref() {
            None => None,
            Some("c") => Some('c'),
            Some("b") => Some('b'),
            Some(other) => {
                return Err(format!(
                    "CDI spec '{}' declares unknown device type '{other}'",
                    spec_path.display()
                ))
            }
        };
        let (device_type, major, minor) =
            verify_device_node(Path::new(host), expect_type, node.major, node.minor)
                .map_err(|e| format!("CDI spec '{}': {e}", spec_path.display()))?;
        if !node.path.starts_with('/') {
            return Err(format!(
                "CDI spec '{}' declares non-absolute container path '{}'",
                spec_path.display(),
                node.path
            ));
        }
        selection.devices.push(OciLinuxDevice {
            path: node.path.clone(),
            device_type: device_type.to_string(),
            major,
            minor,
            file_mode: None,
            uid: None,
            gid: None,
            host_path: Some(host.to_string()),
        });
    }
    for mount in &edits.mounts {
        let host = Path::new(&mount.host_path);
        // Profile and UNC gates are zero-I/O and run before the
        // shared check, which canonicalizes. A hostile CDI host
        // path must not dial.
        crate::mounts::validate_user_volume_source_lexical(host)?;
        crate::mounts::validate_no_sensitive_mount(std::slice::from_ref(&host))?;
        if !mount.path.starts_with('/') {
            return Err(format!(
                "CDI spec '{}' declares non-absolute mount destination '{}'",
                spec_path.display(),
                mount.path
            ));
        }
        let mut options = mount.options.clone();
        if options.is_empty() {
            options.push("rbind".to_string());
        }
        selection.mounts.push(OciMount {
            destination: mount.path.clone(),
            mount_type: Some("bind".to_string()),
            source: Some(mount.host_path.clone()),
            options,
        });
    }
    selection.env.extend(edits.env.iter().cloned());
    let hooks = validate_and_convert_hooks(spec_path, kind, edits, verify_hook_binary_path)?;
    selection.hooks.extend(hooks);
    Ok(())
}

/// Verify one host device node without following symlinks:
/// symlink → refuse; non-device → refuse; stated type/major/minor
/// must match the live node exactly, unstated identity is read
/// live and returned for pinning into the OCI rule. Unix-only:
/// other platforms fail closed (device isolation needs rdev).
pub fn verify_device_node(
    path: &Path,
    expect_type: Option<char>,
    expect_major: Option<i64>,
    expect_minor: Option<i64>,
) -> Result<(char, i64, i64), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("device '{}' unreadable: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "device '{}' is a symlink, refusing",
                path.display()
            ));
        }
        let file_type = meta.file_type();
        let live_type = if file_type.is_char_device() {
            'c'
        } else if file_type.is_block_device() {
            'b'
        } else {
            return Err(format!(
                "device '{}' is not a char or block node",
                path.display()
            ));
        };
        if let Some(expect) = expect_type {
            if live_type != expect {
                return Err(format!(
                    "device '{}' type mismatch: expected '{expect}', found '{live_type}'",
                    path.display()
                ));
            }
        }
        let rdev = meta.rdev() as libc::dev_t;
        let (live_major, live_minor) = (libc::major(rdev) as i64, libc::minor(rdev) as i64);
        if let Some(expect) = expect_major {
            if live_major != expect {
                return Err(format!(
                    "device '{}' major mismatch: expected {expect}, found {live_major}",
                    path.display()
                ));
            }
        }
        if let Some(expect) = expect_minor {
            if live_minor != expect {
                return Err(format!(
                    "device '{}' minor mismatch: expected {expect}, found {live_minor}",
                    path.display()
                ));
            }
        }
        Ok((live_type, live_major, live_minor))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, expect_type, expect_major, expect_minor);
        Err("device verification requires unix (rdev)".to_string())
    }
}

/// Expected `/dev/kvm` identity: char device 10:232.
pub const KVM_MAJOR: i64 = 10;
/// Expected `/dev/kvm` identity: char device 10:232.
pub const KVM_MINOR: i64 = 232;

/// Verify `/dev/kvm` as char device 10:232 (never following
/// symlinks, no `--privileged` flag or extra capabilities) and
/// build its OCI device entry. Fails closed when unavailable.
pub fn verify_kvm_node() -> Result<OciLinuxDevice, String> {
    verify_kvm_node_at(Path::new("/dev/kvm"))
}

/// [`verify_kvm_node`] over an injectable path (unit tests pin
/// symlink/regular-file/missing rejections against a `TempDir`;
/// only production passes `/dev/kvm`).
pub fn verify_kvm_node_at(path: &Path) -> Result<OciLinuxDevice, String> {
    let (device_type, major, minor) =
        verify_device_node(path, Some('c'), Some(KVM_MAJOR), Some(KVM_MINOR))?;
    Ok(OciLinuxDevice {
        path: "/dev/kvm".to_string(),
        device_type: device_type.to_string(),
        major,
        minor,
        file_mode: None,
        uid: None,
        gid: None,
        host_path: Some(path.display().to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NVIDIA fixture: two GPUs (env-only for cross-platform
    /// selection tests) plus a MIG kind variant.
    const NVIDIA_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "nvidia.com/gpu",
        "devices": [
            {"name": "0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=0"]}},
            {"name": "1", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=1"]}}
        ],
        "containerEdits": {"env": ["NVIDIA_DRIVER_CAPABILITIES=all"]}
    }"#;

    const MIG_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "nvidia.com/mig",
        "devices": [
            {"name": "MIG-GPU-0/0/0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=MIG-GPU-0/0/0"]}}
        ]
    }"#;

    /// AMD fixture: one card (env-only).
    const AMD_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "amd.com/gpu",
        "devices": [
            {"name": "card0", "containerEdits": {"env": ["ROCR_VISIBLE_DEVICES=0"]}}
        ]
    }"#;

    /// Intel fixture: one card (env-only).
    const INTEL_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "intel.com/gpu",
        "devices": [
            {"name": "card1", "containerEdits": {"env": ["ONEAPI_DEVICE_SELECTOR=level_zero:0"]}}
        ]
    }"#;

    /// Unknown-class fixture: skipped, never an error (vendor
    /// domains are open, but only known classes route).
    const OTHER_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "example.com/bogus",
        "devices": [
            {"name": "0", "containerEdits": {"env": ["OTHER=1"]}}
        ]
    }"#;

    /// Intel driver-kind fixtures (real Linux vendor domain).
    const I915_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "gpu.intel.com/i915",
        "devices": [
            {"name": "card2", "containerEdits": {"env": ["INTEL_I915_DEVICE=card2"]}}
        ]
    }"#;

    const XE_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "gpu.intel.com/xe",
        "devices": [
            {"name": "card3", "containerEdits": {"env": ["INTEL_XE_DEVICE=card3"]}}
        ]
    }"#;

    /// Future-vendor fixture: any validated domain routes.
    const ACME_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "acme.gpu/gpu",
        "devices": [
            {"name": "acme0", "containerEdits": {"env": ["ACME_GPU=acme0"]}}
        ]
    }"#;

    fn fixture_dir() -> runner_core::test_support::TempDir {
        let dir = runner_core::test_support::TempDir::new("cdi").unwrap();
        std::fs::write(dir.path().join("nvidia.json"), NVIDIA_JSON).unwrap();
        std::fs::write(dir.path().join("mig.json"), MIG_JSON).unwrap();
        std::fs::write(dir.path().join("amd.json"), AMD_JSON).unwrap();
        std::fs::write(dir.path().join("intel.json"), INTEL_JSON).unwrap();
        std::fs::write(dir.path().join("i915.json"), I915_JSON).unwrap();
        std::fs::write(dir.path().join("xe.json"), XE_JSON).unwrap();
        std::fs::write(dir.path().join("acme.json"), ACME_JSON).unwrap();
        std::fs::write(dir.path().join("other.json"), OTHER_JSON).unwrap();
        std::fs::write(dir.path().join("notes.txt"), "not a spec").unwrap();
        dir
    }

    #[test]
    fn discover_loads_json_skips_missing_and_rejects_malformed() {
        let dir = fixture_dir();
        let missing = dir.path().join("absent-dir");
        let specs = discover_cdi_specs(&[missing, dir.path().to_path_buf()]).unwrap();
        // Eight JSON specs (notes.txt ignored), sorted by path.
        assert_eq!(specs.len(), 8);
        assert!(specs.windows(2).all(|pair| pair[0].path <= pair[1].path));
        // Malformed JSON fails closed, naming the file.
        std::fs::write(dir.path().join("bad.json"), "{oops").unwrap();
        let err = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap_err();
        assert!(err.contains("bad.json"), "{err}");
        assert!(err.contains("malformed"), "{err}");
    }

    #[test]
    fn select_matches_names_all_and_vendors() {
        let dir = fixture_dir();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        // Qualified + bare names (nvidia first on collision).
        let one = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap();
        assert_eq!(
            one.env,
            vec![
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
                "NVIDIA_VISIBLE_DEVICES=0".to_string()
            ]
        );
        let bare = select_requested(&specs, &["1".to_string()]).unwrap();
        assert!(bare.env.iter().any(|e| e == "NVIDIA_VISIBLE_DEVICES=1"));
        // Unknown names fail closed; unknown kinds never match.
        assert!(select_requested(&specs, &["nvidia.com/gpu=9".to_string()]).is_err());
        assert!(select_requested(&specs, &["ghost".to_string()]).is_err());
        // "all" takes every device in every accepted-kind spec.
        // Base edits apply once per contributing spec (1 nvidia
        // base + 2 device + 1 mig + 1 amd + 1 intel + 1 i915 +
        // 1 xe + 1 acme; unknown class skips).
        let all = select_requested(&specs, &["all".to_string()]).unwrap();
        assert_eq!(all.env.len(), 1 + 2 + 1 + 1 + 1 + 1 + 1 + 1);
        assert!(!all.env.iter().any(|e| e == "OTHER=1"));
        // Vendor isolation: amd selection sees only amd devices.
        let amd = select_cdi_devices(&specs, "amd.com", &["card0".to_string()]).unwrap();
        assert_eq!(amd.env, vec!["ROCR_VISIBLE_DEVICES=0".to_string()]);
        assert!(select_cdi_devices(&specs, "amd.com", &["0".to_string()]).is_err());
        // MIG kind accepted under the nvidia vendor.
        let mig = select_requested(&specs, &["MIG-GPU-0/0/0".to_string()]).unwrap();
        assert!(mig.env.iter().any(|e| e.contains("MIG-GPU-0/0/0")));
    }

    #[test]
    fn select_accepts_intel_vendor_last() {
        let dir = fixture_dir();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        // Qualified and bare Intel names resolve; vendor
        // isolation holds (intel selection never sees nvidia).
        let qualified = select_requested(&specs, &["intel.com/gpu=card1".to_string()]).unwrap();
        assert_eq!(
            qualified.env,
            vec!["ONEAPI_DEVICE_SELECTOR=level_zero:0".to_string()]
        );
        let bare = select_requested(&specs, &["card1".to_string()]).unwrap();
        assert_eq!(
            bare.env,
            vec!["ONEAPI_DEVICE_SELECTOR=level_zero:0".to_string()]
        );
        assert!(select_cdi_devices(&specs, "intel.com", &["0".to_string()]).is_err());
    }

    #[test]
    fn accepted_kind_table_covers_vendors_and_classes() {
        for kind in [
            "nvidia.com/gpu",
            "nvidia.com/mig",
            "amd.com/gpu",
            "amd.com/mig",
            "intel.com/gpu",
            "gpu.intel.com/gpu",
            "gpu.intel.com/i915",
            "gpu.intel.com/xe",
            "acme.gpu/gpu",
            "future.accel/accel",
            "x.io/mig",
            "a/gpu",
            "0/accel",
            "my-vendor.example-site42/accel",
        ] {
            assert!(is_accepted_kind(kind), "{kind}");
        }
        let long_vendor = format!("{}/gpu", "v".repeat(129));
        for kind in [
            "",
            "gpu",
            "nvidia.com",
            "nvidia.com/",
            "/gpu",
            "a/b/c",
            "nvidia.com//gpu",
            "nvidia.com/bogus",
            "example.com/other",
            "intel.com/xe",
            "intel.com/i915",
            "amd.com/GPU",
            "NVIDIA.COM/gpu",
            "Nvidia.com/gpu",
            "-bad.com/gpu",
            "bad.com-/gpu",
            ".bad/gpu",
            "bad./gpu",
            "a..b/gpu",
            "..",
            "white space/gpu",
            "tab\tsep/gpu",
            "under_score/gpu",
            "slash/ven/dor/gpu",
            long_vendor.as_str(),
        ] {
            assert!(!is_accepted_kind(kind), "{kind}");
        }
        // 128-byte vendors are the ceiling, not over it.
        assert!(is_accepted_kind(&format!("{}/gpu", "v".repeat(125))));
        assert_eq!(kind_vendor("acme.gpu/gpu"), Some("acme.gpu"));
        assert_eq!(kind_vendor("a/b/c"), None);
        assert_eq!(kind_vendor("noslash"), None);
    }

    #[test]
    fn select_accepts_intel_driver_kinds_and_future_vendors() {
        let dir = fixture_dir();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        // Deterministic order: pinned vendors, then discovered.
        assert_eq!(
            ordered_vendors(&specs),
            vec![
                "nvidia.com".to_string(),
                "amd.com".to_string(),
                "intel.com".to_string(),
                "gpu.intel.com".to_string(),
                "acme.gpu".to_string(),
            ]
        );
        // Qualified + bare resolution for the new kinds.
        for (request, want) in [
            ("gpu.intel.com/i915=card2", "INTEL_I915_DEVICE=card2"),
            ("gpu.intel.com/xe=card3", "INTEL_XE_DEVICE=card3"),
            ("acme.gpu/gpu=acme0", "ACME_GPU=acme0"),
            ("card2", "INTEL_I915_DEVICE=card2"),
            ("card3", "INTEL_XE_DEVICE=card3"),
            ("acme0", "ACME_GPU=acme0"),
        ] {
            let one = select_requested(&specs, &[request.to_string()]).unwrap();
            assert_eq!(one.env, vec![want.to_string()], "{request}");
        }
        // Unknown classes refuse even for known vendors.
        for bad in [
            "nvidia.com/bogus=0",
            "example.com/bogus=0",
            "intel.com/xe=card2",
        ] {
            let err = select_requested(&specs, &[bad.to_string()]).unwrap_err();
            assert!(err.contains("not accepted"), "{bad}: {err}");
        }
    }

    #[test]
    fn vendor_matching_is_exact_and_hooks_stay_nvidia_only() {
        // `nvidia.com.evil` is a valid vendor domain, but exact
        // matching keeps it out of `nvidia.com` selections (the
        // old `starts_with` would have merged them).
        let evil = parse_cdi_spec_bytes(
            std::path::Path::new("evil.json"),
            br#"{"cdiVersion": "0.5.0", "kind": "nvidia.com.evil/gpu",
                "devices": [{"name": "x", "containerEdits": {"env": ["EVIL=1"]}}]}"#,
        )
        .unwrap();
        let specs = [evil];
        let none = select_cdi_devices(&specs, "nvidia.com", &["all".to_string()]).unwrap();
        assert!(none.env.is_empty());
        let one = select_requested(&specs, &["nvidia.com.evil/gpu=x".to_string()]).unwrap();
        assert_eq!(one.env, vec!["EVIL=1".to_string()]);
        // Malformed kinds never route, even bare.
        let malformed = parse_cdi_spec_bytes(
            std::path::Path::new("malformed.json"),
            br#"{"cdiVersion": "0.5.0", "kind": "UPPER/gpu",
                "devices": [{"name": "u", "containerEdits": {"env": ["U=1"]}}]}"#,
        )
        .unwrap();
        let specs = [malformed];
        assert!(select_requested(&specs, &["u".to_string()]).is_err());
        assert!(select_requested(&specs, &["all".to_string()])
            .unwrap()
            .env
            .is_empty());
        // Hooks on non-NVIDIA kinds still fail closed: vendor
        // openness never extends to hook execution.
        let hooked = parse_cdi_spec_bytes(
            std::path::Path::new("hooked.json"),
            br#"{"cdiVersion": "0.5.0", "kind": "intel.com/gpu",
                "devices": [{"name": "h", "containerEdits": {"hooks": [
                    {"hookName": "createContainer", "path": "/usr/bin/nvidia-cdi-hook",
                     "args": ["nvidia-cdi-hook", "update-ldcache"]}]}}]}"#,
        )
        .unwrap();
        let specs = [hooked];
        let err = select_requested(&specs, &["intel.com/gpu=h".to_string()]).unwrap_err();
        assert!(err.contains("hook"), "{err}");
    }

    #[test]
    fn qualified_kind_does_not_cross_classes() {
        let dir = runner_core::test_support::TempDir::new("cdi-kind").unwrap();
        std::fs::write(
            dir.path().join("gpu.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=gpu0"]}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("mig.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/mig",
                "devices": [{"name": "0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=mig0"]}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let mig = select_requested(&specs, &["nvidia.com/mig=0".to_string()]).unwrap();
        assert_eq!(mig.env, vec!["NVIDIA_VISIBLE_DEVICES=mig0".to_string()]);
        let gpu = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap();
        assert_eq!(gpu.env, vec!["NVIDIA_VISIBLE_DEVICES=gpu0".to_string()]);
        // Bare name still prefers nvidia.com/gpu (vendor scan order).
        let bare = select_requested(&specs, &["0".to_string()]).unwrap();
        assert_eq!(bare.env, vec!["NVIDIA_VISIBLE_DEVICES=gpu0".to_string()]);
        let err = select_requested(&specs, &["nvidia.com/bogus=0".to_string()]).unwrap_err();
        assert!(err.contains("not accepted"), "{err}");
    }

    #[test]
    fn select_refuses_hooks_at_device_and_spec_level() {
        let dir = runner_core::test_support::TempDir::new("cdi-hooks").unwrap();
        std::fs::write(
            dir.path().join("device-hooks.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {
                    "hooks": [{"hook": "/bin/true", "args": ["x"]}]}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("spec-hooks.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "amd.com/gpu",
                "containerEdits": {"hooks": [{"hook": "/bin/true"}]},
                "devices": [{"name": "card0", "containerEdits": {}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let err = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap_err();
        assert!(err.contains("hooks"), "{err}");
        assert!(err.contains("device-hooks.json"), "{err}");
        let err = select_requested(&specs, &["amd.com/gpu=card0".to_string()]).unwrap_err();
        assert!(err.contains("hooks"), "{err}");
        assert!(err.contains("spec-hooks.json"), "{err}");
    }

    #[test]
    fn select_enforces_sensitive_mount_policy() {
        let dir = runner_core::test_support::TempDir::new("cdi-mounts").unwrap();
        std::fs::write(
            dir.path().join("evil.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {
                    "mounts": [{"hostPath": "/etc/ssl", "path": "/certs"}]}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("kind.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "1", "containerEdits": {
                    "mounts": [{"hostPath": "/workspace/cdi-libs", "path": "/libs",
                                "options": ["ro", "nosuid", "nodev", "bind"]}]}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let err = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap_err();
        assert!(err.contains("/etc/ssl"), "{err}");
        let ok = select_requested(&specs, &["nvidia.com/gpu=1".to_string()]).unwrap();
        assert_eq!(ok.mounts.len(), 1);
        assert_eq!(ok.mounts[0].destination, "/libs");
        assert_eq!(ok.mounts[0].mount_type.as_deref(), Some("bind"));
        assert_eq!(
            ok.mounts[0].options,
            vec!["ro", "nosuid", "nodev", "bind"]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn base_edits_apply_once_and_duplicates_collapse() {
        let dir = runner_core::test_support::TempDir::new("cdi-dedup").unwrap();
        std::fs::write(
            dir.path().join("shared.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "containerEdits": {
                    "env": ["NVIDIA_DRIVER_CAPABILITIES=all"],
                    "mounts": [{"hostPath": "/workspace/cdi-libs", "path": "/libs"}]
                },
                "devices": [
                    {"name": "0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=0"]}},
                    {"name": "1", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=1"]}}
                ]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let all = select_requested(&specs, &["all".to_string()]).unwrap();
        assert_eq!(
            all.env,
            vec![
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
                "NVIDIA_VISIBLE_DEVICES=0".to_string(),
                "NVIDIA_VISIBLE_DEVICES=1".to_string(),
            ]
        );
        assert_eq!(all.mounts.len(), 1);
        // The same device named twice contributes one mount.
        let twice =
            select_requested(&specs, &["nvidia.com/gpu=0".to_string(), "0".to_string()]).unwrap();
        assert_eq!(twice.mounts.len(), 1);
        assert_eq!(
            twice.env,
            vec![
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
                "NVIDIA_VISIBLE_DEVICES=0".to_string(),
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
                "NVIDIA_VISIBLE_DEVICES=0".to_string(),
            ]
        );
        let mut synthetic = CdiSelection {
            devices: vec![
                OciLinuxDevice {
                    path: "/dev/nvidia0".to_string(),
                    device_type: "c".to_string(),
                    major: 195,
                    minor: 0,
                    file_mode: None,
                    uid: None,
                    gid: None,
                    host_path: None,
                },
                OciLinuxDevice {
                    path: "/dev/nvidia0".to_string(),
                    device_type: "c".to_string(),
                    major: 195,
                    minor: 0,
                    file_mode: None,
                    uid: None,
                    gid: None,
                    host_path: None,
                },
                OciLinuxDevice {
                    path: "/dev/nvidia1".to_string(),
                    device_type: "c".to_string(),
                    major: 195,
                    minor: 1,
                    file_mode: None,
                    uid: None,
                    gid: None,
                    host_path: None,
                },
            ],
            mounts: vec![
                OciMount {
                    destination: "/libs".to_string(),
                    mount_type: Some("bind".to_string()),
                    source: Some("/workspace/cdi-libs".to_string()),
                    options: vec!["rbind".to_string()],
                },
                OciMount {
                    destination: "/libs".to_string(),
                    mount_type: Some("bind".to_string()),
                    source: Some("/workspace/cdi-libs".to_string()),
                    options: vec!["rbind".to_string()],
                },
            ],
            env: vec!["KEEP=1".to_string(), "KEEP=1".to_string()],
            hooks: vec![
                OciHook {
                    path: "/usr/bin/nvidia-cdi-hook".to_string(),
                    args: vec!["nvidia-cdi-hook".to_string(), "chmod".to_string()],
                    env: Vec::new(),
                    timeout: None,
                },
                OciHook {
                    path: "/usr/bin/nvidia-cdi-hook".to_string(),
                    args: vec!["nvidia-cdi-hook".to_string(), "chmod".to_string()],
                    env: Vec::new(),
                    timeout: None,
                },
            ],
        };
        dedup_selection(&mut synthetic);
        assert_eq!(synthetic.devices.len(), 2);
        assert_eq!(synthetic.mounts.len(), 1);
        assert_eq!(synthetic.env.len(), 2);
        assert_eq!(synthetic.hooks.len(), 1);
    }

    #[test]
    fn select_rejects_profile_and_unc_mounts_with_zero_io() {
        let dir = runner_core::test_support::TempDir::new("cdi-profile").unwrap();
        std::fs::write(
            dir.path().join("profile.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {
                    "mounts": [{"hostPath": "C:\\Users\\Alice\\secrets", "path": "/secrets"}]}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("unc.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "1", "containerEdits": {
                    "mounts": [{"hostPath": "\\\\server\\share\\data", "path": "/data"}]}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let err = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap_err();
        assert!(
            err.contains("user profiles") || err.contains("Users"),
            "{err}"
        );
        let err = select_requested(&specs, &["nvidia.com/gpu=1".to_string()]).unwrap_err();
        assert!(
            err.contains("UNC") || err.contains("user profiles"),
            "{err}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn verify_device_node_checks_type_and_identity() {
        // /dev/null: char 1:3 on every unix CI host.
        assert_eq!(
            verify_device_node(Path::new("/dev/null"), Some('c'), Some(1), Some(3)).unwrap(),
            ('c', 1, 3)
        );
        // Unstated identity reads live.
        assert_eq!(
            verify_device_node(Path::new("/dev/null"), None, None, None).unwrap(),
            ('c', 1, 3)
        );
        // Mismatches fail closed.
        assert!(verify_device_node(Path::new("/dev/null"), Some('b'), None, None).is_err());
        assert!(verify_device_node(Path::new("/dev/null"), None, Some(9), None).is_err());
        assert!(verify_device_node(Path::new("/dev/null"), None, None, Some(9)).is_err());
        let dir = runner_core::test_support::TempDir::new("cdi-nodes").unwrap();
        // Regular files are not device nodes.
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"x").unwrap();
        assert!(verify_device_node(&plain, None, None, None).is_err());
        // Symlinks never followed, even to real nodes.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        let err = verify_device_node(&link, None, None, None).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        // Missing paths fail closed.
        assert!(verify_device_node(&dir.path().join("absent"), None, None, None).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn select_verifies_nodes_against_live_host() {
        let dir = runner_core::test_support::TempDir::new("cdi-nodes-sel").unwrap();
        std::fs::write(
            dir.path().join("null.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [
                    {"name": "good", "containerEdits": {"deviceNodes": [
                        {"path": "/dev/nvidia0", "hostPath": "/dev/null",
                         "type": "c", "major": 1, "minor": 3}]}},
                    {"name": "live", "containerEdits": {"deviceNodes": [
                        {"path": "/dev/nvidia1", "hostPath": "/dev/null"}]}},
                    {"name": "bad", "containerEdits": {"deviceNodes": [
                        {"path": "/dev/nvidia9", "hostPath": "/dev/null",
                         "type": "c", "major": 1, "minor": 9}]}}
                ]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let good = select_requested(&specs, &["nvidia.com/gpu=good".to_string()]).unwrap();
        assert_eq!(good.devices.len(), 1);
        assert_eq!(good.devices[0].path, "/dev/nvidia0");
        assert_eq!(good.devices[0].device_type, "c");
        assert_eq!((good.devices[0].major, good.devices[0].minor), (1, 3));
        // Path-only entries pin the live identity.
        let live = select_requested(&specs, &["nvidia.com/gpu=live".to_string()]).unwrap();
        assert_eq!((live.devices[0].major, live.devices[0].minor), (1, 3));
        // Identity mismatch fails closed.
        assert!(select_requested(&specs, &["nvidia.com/gpu=bad".to_string()]).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn kvm_node_rejects_non_kvm_paths() {
        // /dev/null is char but not 10:232.
        assert!(verify_kvm_node_at(Path::new("/dev/null")).is_err());
        let dir = runner_core::test_support::TempDir::new("cdi-kvm").unwrap();
        assert!(verify_kvm_node_at(&dir.path().join("absent")).is_err());
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"x").unwrap();
        assert!(verify_kvm_node_at(&plain).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        assert!(verify_kvm_node_at(&link).is_err());
        // Positive path only where the host actually has KVM
        // (documents intent; passes on KVM-less CI).
        if Path::new("/dev/kvm").exists() {
            let node = verify_kvm_node().unwrap();
            assert_eq!(node.path, "/dev/kvm");
            assert_eq!(node.device_type, "c");
            assert_eq!((node.major, node.minor), (10, 232));
        }
    }

    /// Temp hook-bindir with a planted `nvidia-cdi-hook` regular
    /// file, plus a verifier closure pinned to that dir (the
    /// injectable-verifier seam production fills with
    /// [`verify_hook_binary_path`]).
    fn hook_bindir() -> (runner_core::test_support::TempDir, PathBuf, String) {
        let dir = runner_core::test_support::TempDir::new("cdi-hook").unwrap();
        let bin = dir.path().join("nvidia-cdi-hook");
        std::fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        let bindir = dir.path().to_str().unwrap().to_string();
        (dir, bin, bindir)
    }

    /// One hook entry as untyped spec JSON (what discovery
    /// hands selection).
    fn hook_json(path: &str, name: &str, args: &[&str], env: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "hookName": name,
            "path": path,
            "args": args,
            "env": env,
        })
    }

    fn edits_with_hooks(hooks: Vec<serde_json::Value>) -> CdiEdits {
        CdiEdits {
            hooks,
            ..CdiEdits::default()
        }
    }

    #[test]
    fn hooks_validate_each_allowlisted_subcommand() {
        let (_dir, bin, bindir) = hook_bindir();
        let bin_str = bin.to_str().unwrap();
        let verify = |p: &Path| verify_hook_binary_path_in(p, &[bindir.as_str()]);
        let spec = Path::new("nvidia.json");
        let cases: Vec<(Vec<&str>, Vec<&str>)> = vec![
            // update-ldcache with folder + ldconfig roots.
            (
                vec![
                    "nvidia-cdi-hook",
                    "update-ldcache",
                    "--folder",
                    "/usr/lib/x86_64-linux-gnu",
                    "--ldconfig-path",
                    "/sbin/ldconfig",
                ],
                vec!["NVIDIA_CTK_DEBUG=false"],
            ),
            // create-symlinks with a source::target link spec.
            (
                vec![
                    "nvidia-cdi-hook",
                    "create-symlinks",
                    "--link",
                    "libcuda.so.1::/usr/lib/x86_64-linux-gnu/libcuda.so.1",
                ],
                vec!["NVIDIA_CTK_DEBUG=false"],
            ),
            // enable-cuda-compat takes no further arguments.
            (
                vec!["nvidia-cdi-hook", "enable-cuda-compat"],
                vec!["NVIDIA_CTK_DEBUG=true"],
            ),
            // chmod with an octal mode and bare paths.
            (
                vec![
                    "nvidia-cdi-hook",
                    "chmod",
                    "--mode",
                    "0755",
                    "/usr/lib/x86_64-linux-gnu",
                ],
                vec![],
            ),
            // chmod with mode + path flags (real nvidia-ctk
            // shape), space and `=` forms.
            (
                vec![
                    "nvidia-cdi-hook",
                    "chmod",
                    "--mode",
                    "0755",
                    "--path",
                    "/dev/nvidia-caps",
                ],
                vec!["NVIDIA_CTK_DEBUG=false"],
            ),
            (
                vec![
                    "nvidia-cdi-hook",
                    "chmod",
                    "--mode=0755",
                    "--path=/dev/nvidia-caps",
                ],
                vec![],
            ),
            // enable-cuda-compat with a driver version, `=` and
            // space forms.
            (
                vec![
                    "nvidia-cdi-hook",
                    "enable-cuda-compat",
                    "--host-driver-version=570.133.20",
                ],
                vec![],
            ),
            (
                vec![
                    "nvidia-cdi-hook",
                    "enable-cuda-compat",
                    "--host-driver-version",
                    "570.133.20",
                ],
                vec![],
            ),
        ];
        for (args, env) in cases {
            let edits = edits_with_hooks(vec![hook_json(bin_str, "createContainer", &args, &env)]);
            let hooks = validate_and_convert_hooks(spec, "nvidia.com/gpu", &edits, verify).unwrap();
            assert_eq!(hooks.len(), 1, "{args:?}");
            assert_eq!(hooks[0].args, args);
            assert_eq!(hooks[0].env, env);
            // The converted path is the verified canonical binary.
            assert_eq!(
                Path::new(&hooks[0].path),
                std::fs::canonicalize(&bin).unwrap()
            );
        }
        // MIG kind validates identically.
        let edits = edits_with_hooks(vec![hook_json(
            bin_str,
            "createContainer",
            &["nvidia-cdi-hook", "enable-cuda-compat"],
            &[],
        )]);
        let hooks = validate_and_convert_hooks(spec, "nvidia.com/mig", &edits, verify).unwrap();
        assert_eq!(hooks.len(), 1);
        // Empty edits convert to nothing (no hooks key downstream).
        let empty =
            validate_and_convert_hooks(spec, "nvidia.com/gpu", &CdiEdits::default(), verify)
                .unwrap();
        assert!(empty.is_empty());
        // Positive timeouts pass through.
        let mut timed = hook_json(
            bin_str,
            "createContainer",
            &["nvidia-cdi-hook", "enable-cuda-compat"],
            &[],
        );
        timed["timeout"] = serde_json::json!(30);
        let edits = edits_with_hooks(vec![timed]);
        let hooks = validate_and_convert_hooks(spec, "nvidia.com/gpu", &edits, verify).unwrap();
        assert_eq!(hooks[0].timeout, Some(30));
    }

    #[test]
    fn hooks_refuse_every_non_allowlisted_gate() {
        let (_dir, bin, bindir) = hook_bindir();
        let bin_str = bin.to_str().unwrap();
        let verify = |p: &Path| verify_hook_binary_path_in(p, &[bindir.as_str()]);
        let spec = Path::new("nvidia.json");
        let good_args = ["nvidia-cdi-hook", "enable-cuda-compat"];
        // (hook JSON, kind): every case must fail closed with
        // "hook" in the error.
        let bad: Vec<(serde_json::Value, &str)> = vec![
            // Malformed entry (no hookName/path at all).
            (serde_json::json!({"hook": "/bin/true"}), "nvidia.com/gpu"),
            // Non-NVIDIA kind with hooks.
            (
                hook_json(bin_str, "createContainer", &good_args, &[]),
                "amd.com/gpu",
            ),
            // Every non-createContainer stage.
            (
                hook_json(bin_str, "prestart", &good_args, &[]),
                "nvidia.com/gpu",
            ),
            (
                hook_json(bin_str, "createRuntime", &good_args, &[]),
                "nvidia.com/gpu",
            ),
            (
                hook_json(bin_str, "startContainer", &good_args, &[]),
                "nvidia.com/gpu",
            ),
            (
                hook_json(bin_str, "poststart", &good_args, &[]),
                "nvidia.com/gpu",
            ),
            (
                hook_json(bin_str, "poststop", &good_args, &[]),
                "nvidia.com/gpu",
            ),
            // Arbitrary binary, relative path, missing file.
            (
                hook_json("/bin/true", "createContainer", &good_args, &[]),
                "nvidia.com/gpu",
            ),
            (
                hook_json("nvidia-cdi-hook", "createContainer", &good_args, &[]),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    &format!("{bindir}/nodir/nvidia-cdi-hook"),
                    "createContainer",
                    &good_args,
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            // Wrong argv0, unknown + newer-unaudited subcommands.
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["sh", "enable-cuda-compat"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "exec"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "disable-device-node-modification"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            // Flag abuse: unknown flag, missing value, `..`,
            // shell metachars, flag smuggling via value.
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "update-ldcache", "--evil", "/x"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "update-ldcache", "--folder"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &[
                        "nvidia-cdi-hook",
                        "update-ldcache",
                        "--folder",
                        "/x/../../etc",
                    ],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "update-ldcache", "--folder", "/x;id"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "update-ldcache", "--folder", "--link"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            // enable-cuda-compat takes no arguments; chmod needs
            // an octal mode.
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "enable-cuda-compat", "--folder", "/x"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "chmod", "--mode", "999", "/x"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "chmod", "--mode"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            // chmod: unknown flags, missing path values, empty
            // `=` values, and hostile path values.
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "chmod", "--evil", "/x"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "chmod", "--mode", "0755", "--path"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "chmod", "--mode=", "--path=/x"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &["nvidia-cdi-hook", "chmod", "--path=/x/../../etc"],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            // enable-cuda-compat: malformed versions (injection,
            // leading dot, empty), bare flags, and extra args.
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &[
                        "nvidia-cdi-hook",
                        "enable-cuda-compat",
                        "--host-driver-version=570;id",
                    ],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &[
                        "nvidia-cdi-hook",
                        "enable-cuda-compat",
                        "--host-driver-version=.570",
                    ],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &[
                        "nvidia-cdi-hook",
                        "enable-cuda-compat",
                        "--host-driver-version=",
                    ],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &[
                        "nvidia-cdi-hook",
                        "enable-cuda-compat",
                        "--host-driver-version",
                    ],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &[
                        "nvidia-cdi-hook",
                        "enable-cuda-compat",
                        "--host-driver-version=570.133.20",
                        "--folder",
                        "/x",
                    ],
                    &[],
                ),
                "nvidia.com/gpu",
            ),
            // Loader-honored env injection + malformed env.
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &good_args,
                    &["LD_PRELOAD=/x.so"],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(
                    bin_str,
                    "createContainer",
                    &good_args,
                    &["LD_LIBRARY_PATH=/x"],
                ),
                "nvidia.com/gpu",
            ),
            (
                hook_json(bin_str, "createContainer", &good_args, &["PATH=/x"]),
                "nvidia.com/gpu",
            ),
            (
                hook_json(bin_str, "createContainer", &good_args, &["NOEQUALS"]),
                "nvidia.com/gpu",
            ),
        ];
        for (raw, kind) in bad {
            let edits = edits_with_hooks(vec![raw]);
            let err = validate_and_convert_hooks(spec, kind, &edits, verify).unwrap_err();
            assert!(err.contains("hook"), "{err}");
            assert!(err.contains("nvidia.json"), "{err}");
        }
        // Non-positive timeouts fail closed.
        for timeout in [0, -5] {
            let mut timed = hook_json(bin_str, "createContainer", &good_args, &[]);
            timed["timeout"] = serde_json::json!(timeout);
            let edits = edits_with_hooks(vec![timed]);
            let err =
                validate_and_convert_hooks(spec, "nvidia.com/gpu", &edits, verify).unwrap_err();
            assert!(err.contains("hook"), "{err}");
        }
    }

    #[test]
    fn hook_binary_verifier_rejects_symlinks_and_misplacement() {
        let (dir, _bin, bindir) = hook_bindir();
        let verify = |p: &Path| verify_hook_binary_path_in(p, &[bindir.as_str()]);
        // A directory named like the binary is not a file.
        let subdir = dir.path().join("sub");
        std::fs::create_dir(&subdir).unwrap();
        let shadow = subdir.join("nvidia-cdi-hook");
        std::fs::create_dir(&shadow).unwrap();
        assert!(verify(&shadow).is_err());
        // Right name, wrong directory (nested under the bindir).
        let nested = subdir.join("bin");
        std::fs::create_dir(&nested).unwrap();
        let nested_bin = nested.join("nvidia-cdi-hook");
        std::fs::write(&nested_bin, b"x").unwrap();
        assert!(verify(&nested_bin).is_err());
        // The planted binary itself verifies.
        let bin = dir.path().join("nvidia-cdi-hook");
        assert_eq!(verify(&bin).unwrap(), std::fs::canonicalize(&bin).unwrap());
    }

    #[test]
    #[cfg(unix)]
    fn hook_binary_verifier_refuses_symlinks() {
        let (dir, bin, bindir) = hook_bindir();
        let verify = |p: &Path| verify_hook_binary_path_in(p, &[bindir.as_str()]);
        // Symlink to the real binary: still refused (never follow).
        let linkdir = dir.path().join("linkdir");
        std::fs::create_dir(&linkdir).unwrap();
        let link = linkdir.join("nvidia-cdi-hook");
        std::os::unix::fs::symlink(&bin, &link).unwrap();
        let err = verify(&link).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn select_refuses_non_create_container_hooks_end_to_end() {
        // Host-independent refusal through the real selection
        // path (wrong stage fails before any binary check, so
        // this passes with or without a toolkit installed).
        let dir = runner_core::test_support::TempDir::new("cdi-hook-sel").unwrap();
        std::fs::write(
            dir.path().join("hooked.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {
                    "env": ["NVIDIA_VISIBLE_DEVICES=0"],
                    "hooks": [{"hookName": "prestart",
                               "path": "/usr/bin/nvidia-cdi-hook",
                               "args": ["nvidia-cdi-hook", "chmod"]}]}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let err = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap_err();
        assert!(err.contains("hook"), "{err}");
    }

    #[test]
    fn select_accepts_audited_nvidia_toolkit_mounts() {
        // The standard `nvidia-ctk cdi generate` bind set
        // (driver libs + hook binary, no device nodes so this
        // runs on toolkit-less CI): all host paths clear the
        // sensitive-mount policy, while a sensitive sibling in
        // the same spec still fails the whole selection closed.
        let dir = runner_core::test_support::TempDir::new("cdi-mount-audit").unwrap();
        std::fs::write(
            dir.path().join("libs.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {"mounts": [
                    {"hostPath": "/usr/lib/x86_64-linux-gnu/libcuda.so.1",
                     "path": "/usr/lib/x86_64-linux-gnu/libcuda.so.1"},
                    {"hostPath": "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1",
                     "path": "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1"},
                    {"hostPath": "/usr/bin/nvidia-cdi-hook",
                     "path": "/usr/bin/nvidia-cdi-hook"}
                ]}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("tainted.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {"mounts": [
                    {"hostPath": "/usr/lib/x86_64-linux-gnu/libcuda.so.1",
                     "path": "/usr/lib/x86_64-linux-gnu/libcuda.so.1"},
                    {"hostPath": "/etc/shadow", "path": "/shadow"}
                ]}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let clean: Vec<_> = specs
            .iter()
            .filter(|s| s.path.file_name().is_some_and(|n| n == "libs.json"))
            .cloned()
            .collect();
        let selection = select_requested(&clean, &["nvidia.com/gpu=0".to_string()]).unwrap();
        assert_eq!(selection.mounts.len(), 3);
        let tainted: Vec<_> = specs
            .iter()
            .filter(|s| s.path.file_name().is_some_and(|n| n == "tainted.json"))
            .cloned()
            .collect();
        let err = select_requested(&tainted, &["nvidia.com/gpu=0".to_string()]).unwrap_err();
        assert!(err.contains("/etc/shadow"), "{err}");
    }

    #[test]
    fn mig_slices_enumerate_from_mig_specs_only() {
        let mig = parse_cdi_spec_bytes(
            std::path::Path::new("mig.json"),
            br#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/mig",
                "devices": [
                    {"name": "0:0", "containerEdits": {}},
                    {"name": "1-2", "containerEdits": {}}
                ]}"#,
        )
        .unwrap();
        let gpu = parse_cdi_spec_bytes(
            std::path::Path::new("gpu.json"),
            br#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {}}]}"#,
        )
        .unwrap();
        let refs = mig_slices_from_specs(&[mig, gpu]).unwrap();
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].gi, 0);
        assert_eq!(refs[0].ci, 0);
        assert_eq!(refs[0].cdi_name, "nvidia.com/mig=0:0");
        assert_eq!(refs[1].cdi_name, "nvidia.com/mig=1-2");
        let candidate = refs[0].to_candidate("cuda:0", 5120);
        assert!(candidate.isolated);
        assert_eq!(candidate.vram_mib, 5120);
        // Malformed MIG names fail closed with the spec named.
        let bad = parse_cdi_spec_bytes(
            std::path::Path::new("bad-mig.json"),
            br#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/mig",
                "devices": [{"name": "gi0", "containerEdits": {}}]}"#,
        )
        .unwrap();
        let err = mig_slices_from_specs(&[bad]).unwrap_err();
        assert!(err.contains("bad-mig.json"), "{err}");
    }

    #[cfg(unix)]
    fn refresh_entry(path: &str, host: Option<&str>, device_type: &str) -> OciLinuxDevice {
        OciLinuxDevice {
            path: path.to_string(),
            device_type: device_type.to_string(),
            major: 195,
            minor: 0,
            file_mode: Some(0o666),
            uid: None,
            gid: None,
            host_path: host.map(str::to_string),
        }
    }

    #[test]
    #[cfg(unix)]
    fn refresh_cdi_devices_reads_live_numbers_from_host() {
        // Stale recorded numbers (195:0) refresh to the live
        // host node (/dev/null = 1:3); the container path and
        // file mode survive untouched.
        let entry = refresh_entry("/dev/nvidia0", Some("/dev/null"), "c");
        let fresh = refresh_cdi_devices(std::slice::from_ref(&entry)).unwrap();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].path, "/dev/nvidia0");
        assert_eq!((fresh[0].major, fresh[0].minor), (1, 3));
        assert_eq!(fresh[0].file_mode, Some(0o666));
        assert_eq!(fresh[0].host_path.as_deref(), Some("/dev/null"));
        // Entries without host tracking fall back to `path`.
        let legacy = refresh_entry("/dev/null", None, "c");
        let fresh = refresh_cdi_devices(std::slice::from_ref(&legacy)).unwrap();
        assert_eq!((fresh[0].major, fresh[0].minor), (1, 3));
    }

    #[test]
    #[cfg(unix)]
    fn refresh_cdi_devices_fails_closed() {
        let dir = runner_core::test_support::TempDir::new("cdi-refresh").unwrap();
        let regular = dir.path().join("plain");
        std::fs::write(&regular, b"x").unwrap();
        // Vanished host node.
        let missing = refresh_entry("/dev/nvidia9", Some("/dev/definitely-missing"), "c");
        let err = refresh_cdi_devices(std::slice::from_ref(&missing)).unwrap_err();
        assert!(err.contains("/dev/nvidia9"), "{err}");
        // Host path is not a device node.
        let plain = refresh_entry("/dev/nvidia0", Some(&regular.display().to_string()), "c");
        assert!(refresh_cdi_devices(std::slice::from_ref(&plain)).is_err());
        // Recorded type outside the c/b pair.
        let bad_type = refresh_entry("/dev/null", Some("/dev/null"), "x");
        assert!(refresh_cdi_devices(std::slice::from_ref(&bad_type)).is_err());
        // Live type no longer matches the recorded type.
        let flipped = refresh_entry("/dev/null", Some("/dev/null"), "b");
        let err = refresh_cdi_devices(std::slice::from_ref(&flipped)).unwrap_err();
        assert!(err.contains("changed type"), "{err}");
    }

    #[test]
    fn reject_ld_preload_env_refuses_injections() {
        assert!(reject_ld_preload_env(&[]).is_ok());
        assert!(reject_ld_preload_env(&["PATH=/bin".to_string()]).is_ok());
        // Prefix-similar keys are not the hook (no false positives).
        assert!(reject_ld_preload_env(&["LD_PRELOAD_FOO=x".to_string()]).is_ok());
        assert!(reject_ld_preload_env(&["ld_preload=x".to_string()]).is_ok());
        let err = reject_ld_preload_env(&["LD_PRELOAD=/evil.so".to_string()]).unwrap_err();
        assert!(err.contains("LD_PRELOAD"), "{err}");
        // Surrounding whitespace does not smuggle it past.
        assert!(reject_ld_preload_env(&[" LD_PRELOAD =/evil.so".to_string()]).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn selection_records_host_path_and_omits_it_from_bundle_json() {
        let spec = parse_cdi_spec_bytes(
            std::path::Path::new("nvidia.json"),
            br#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {"deviceNodes": [
                    {"path": "/dev/nvidia0", "hostPath": "/dev/null",
                     "type": "c", "major": 1, "minor": 3}]}}]}"#,
        )
        .unwrap();
        let selection = select_requested(&[spec], &["nvidia.com/gpu=0".to_string()]).unwrap();
        assert_eq!(selection.devices.len(), 1);
        assert_eq!(selection.devices[0].host_path.as_deref(), Some("/dev/null"));
        // Bundle JSON stays spec-pure: no host path leaks.
        let json = serde_json::to_value(&selection.devices[0]).unwrap();
        assert!(json.get("host_path").is_none(), "{json}");
        assert_eq!(json.get("path").unwrap(), "/dev/nvidia0");
    }

    // Cross-platform coverage for the parts that do not need live
    // device nodes: the serde omission holds everywhere, and off
    // Unix the refresh refuses cleanly (device verification is
    // unix-only by design).
    #[test]
    fn host_path_is_omitted_from_bundle_json_and_refused_off_unix() {
        let device = OciLinuxDevice {
            path: "/dev/nvidia0".to_string(),
            device_type: "c".to_string(),
            major: 195,
            minor: 0,
            file_mode: None,
            uid: None,
            gid: None,
            host_path: Some("/dev/null".to_string()),
        };
        let json = serde_json::to_value(&device).unwrap();
        assert!(json.get("host_path").is_none(), "{json}");
        assert_eq!(json.get("path").unwrap(), "/dev/nvidia0");
        #[cfg(not(unix))]
        {
            let err = refresh_cdi_devices(std::slice::from_ref(&device)).unwrap_err();
            assert!(err.contains("requires unix (rdev)"), "{err}");
        }
    }
}

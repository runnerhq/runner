//! OCI container tier: host runtime probing, v1.0.2 bundle
//! generation, rootless execution, and daemonless registry pulls
//! ([`registry`] resolves references to verified layer descriptors).

pub mod cache;
pub mod cdi;
pub mod download;
pub mod gc;
pub mod nfd;
pub mod pull;
pub mod registry;
pub mod snapshot;
pub mod toc;
pub mod unpack;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::mounts::{
    contains_parent_dir, create_owned_dir, is_verbatim_windows, lexical_normalize,
    validate_no_sensitive_mount, validate_user_volume_source_lexical,
    validate_user_volume_source_traced_gated, TargetHalt, TracedStep,
};

/// OCI runtimes in probe order: standalone rootless runtimes first
/// (fast C, reference, Rust-native), then engine CLIs, daemon last.
pub const OCI_RUNTIME_CANDIDATES: [&str; 5] = ["crun", "runc", "youki", "podman", "docker"];

/// True when `path` names a runnable binary: a regular file, on unix
/// with at least one execute bit set.
fn is_runnable(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && has_exec_bit(&meta))
        .unwrap_or(false)
}

/// Unix execute-bit check (non-unix filesystems report no mode bits).
#[cfg(unix)]
fn has_exec_bit(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn has_exec_bit(_meta: &std::fs::Metadata) -> bool {
    true
}

fn find_in_dirs(name: &str, dirs: impl Iterator<Item = PathBuf>) -> Option<PathBuf> {
    dirs.map(|dir| dir.join(name))
        .find(|path| is_runnable(path))
}

/// `which` over an explicit PATH value (pure; unit-tested without
/// touching the process environment).
pub fn find_on_path_with(name: &str, path_var: &str) -> Option<PathBuf> {
    find_in_dirs(name, std::env::split_paths(path_var))
}

/// `which` over the process PATH.
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|path| find_in_dirs(name, std::env::split_paths(&path)))
}

/// Discover the OCI runtime binary: an explicit config override wins
/// (a missing override fails closed naming the path); otherwise the
/// first runnable candidate on PATH in [`OCI_RUNTIME_CANDIDATES`]
/// order. Absence reports every name searched plus platform install
/// guidance so `--strict` callers (and humans) get an actionable
/// diagnostic; strict enforcement itself binds at execution time.
pub fn probe_oci_runtime(explicit: Option<&Path>) -> Result<PathBuf, String> {
    probe_oci_runtime_with(explicit, &|name| find_on_path(name))
}

/// True on Windows Subsystem for Linux (either generation).
fn is_wsl() -> bool {
    std::fs::read_to_string("/proc/version")
        .map(|version| version.to_ascii_lowercase().contains("microsoft"))
        .unwrap_or(false)
}

/// Install guidance for the detected host platform (pure over
/// injected facts for unit tests).
fn install_guidance_for(os: &str, wsl: bool) -> &'static str {
    if wsl {
        return "install crun inside WSL2 (sudo apt install crun) or use podman";
    }
    match os {
        "windows" => {
            "install WSL2 (wsl --install) or Podman for Windows, or use --driver process (pure Windows NT)"
        }
        "macos" => "run brew install podman && podman machine start, or use --driver process (native Seatbelt)",
        _ => "install crun or runc via apt, dnf, or pacman",
    }
}

/// Install guidance for this host.
pub fn install_guidance() -> &'static str {
    install_guidance_for(std::env::consts::OS, is_wsl())
}

fn probe_oci_runtime_with(
    explicit: Option<&Path>,
    lookup: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return if is_runnable(path) {
            Ok(path.to_path_buf())
        } else {
            Err(format!(
                "configured OCI runtime '{}' is not a runnable binary",
                path.display()
            ))
        };
    }
    for candidate in OCI_RUNTIME_CANDIDATES {
        if let Some(path) = lookup(candidate) {
            return Ok(path);
        }
    }
    Err(format!(
        "no OCI runtime found on PATH (looked for {}); {} or set [sandbox.container] runtime_path",
        OCI_RUNTIME_CANDIDATES.join(", "),
        install_guidance()
    ))
}

/// OCI runtime-spec version this generator targets.
pub const OCI_SPEC_VERSION: &str = "1.0.2";
/// Job working directory inside the container.
pub const OCI_WORKDIR: &str = "/workspace";

/// Invoker UID/GID for the rootless 1:1 user-namespace mapping.
fn invoker_ids() -> (u32, u32) {
    #[cfg(unix)]
    {
        (
            nix::unistd::Uid::current().as_raw(),
            nix::unistd::Gid::current().as_raw(),
        )
    }
    #[cfg(not(unix))]
    {
        (0, 0)
    }
}

/// OCI `config.json` bundle specification (runtime-spec subset).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciBundleSpec {
    #[serde(rename = "ociVersion")]
    pub oci_version: String,
    pub process: OciProcess,
    pub root: OciRoot,
    pub hostname: String,
    pub mounts: Vec<OciMount>,
    pub linux: OciLinux,
    /// Free-form annotations (records the requested image; the
    /// rootfs itself stays minimal until the engine flows land).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub annotations: HashMap<String, String>,
    /// Audited CDI hooks (runtime-spec `hooks`): `None` (omitted
    /// from `config.json`) unless [`Self::with_hooks`] attached
    /// validated `createContainer` hooks from CDI selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<OciHooks>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciProcess {
    pub user: OciUser,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub terminal: bool,
    #[serde(rename = "noNewPrivileges")]
    pub no_new_privileges: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciUser {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciRoot {
    pub path: String,
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciMount {
    pub destination: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub mount_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciNamespace {
    #[serde(rename = "type")]
    pub ns_type: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciIdMapping {
    #[serde(rename = "containerID")]
    pub container_id: u32,
    #[serde(rename = "hostID")]
    pub host_id: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OciLinuxCpu {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u64>,
    /// OCI `cpus` cpuset (`0-3,8`): omitted unless
    /// [`OciBundleSpec::with_cpuset`] set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<String>,
    /// OCI `mems` cpuset: omitted unless `with_cpuset` set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mems: Option<String>,
    /// OCI `period` in microseconds (`10_000` low-latency or
    /// `100_000` default): omitted unless
    /// [`OciBundleSpec::with_cpu_period_us`] set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OciLinuxMemory {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    /// OCI `reservation` (`memory.low` soft protection): omitted
    /// unless [`OciBundleSpec::with_memory_qos`] set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation: Option<i64>,
    /// OCI `swap` (total memory+swap): omitted unless
    /// `with_memory_qos` set it. Validated `>= limit` when a
    /// limit is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciLinuxPids {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
}

/// OCI `linux.devices[]` entry: a host device node exposed into
/// the container (runtime-spec `linux.device`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciLinuxDevice {
    pub path: String,
    #[serde(rename = "type")]
    pub device_type: String,
    pub major: i64,
    pub minor: i64,
    #[serde(rename = "fileMode", skip_serializing_if = "Option::is_none")]
    pub file_mode: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Host-side node backing `path`, for re-verification
    /// between selection and use (dynamic `nvidia-caps`/VF
    /// nodes can vanish or renumber). Never serialized: the
    /// bundle keeps the spec-pure container path plus the
    /// live major:minor pair only.
    #[serde(skip, default)]
    pub host_path: Option<String>,
}

/// OCI `linux.resources.devices[]` cgroup rule: `allow: false`
/// with no type/major/minor denies everything; per-device allows
/// carry exact type, major, minor, and access.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciLinuxDeviceCgroup {
    pub allow: bool,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub major: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minor: Option<i64>,
    pub access: String,
}

/// OCI `hooks` section (runtime-spec subset): only the
/// `createContainer` stage is ever populated — every other CDI
/// `hookName` fails closed at selection, so no other stage can
/// reach a bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciHooks {
    #[serde(
        rename = "createContainer",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub create_container: Vec<OciHook>,
}

/// One OCI hook entry (runtime-spec `hooks.createContainer[]`):
/// an absolute host binary plus argv, env, and an optional
/// positive timeout. Values arrive only from validated CDI
/// hooks (see `cdi::validate_and_convert_hooks`) — never from
/// raw spec JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciHook {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciLinuxResources {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<OciLinuxCpu>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<OciLinuxMemory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids: Option<OciLinuxPids>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<OciLinuxDeviceCgroup>,
}

/// Default fork-bomb ceiling for launched containers (mirrors
/// the process-tier `DEFAULT_PIDS_MAX`).
pub const DEFAULT_CONTAINER_PIDS_MAX: i64 = 512;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciLinux {
    pub namespaces: Vec<OciNamespace>,
    #[serde(rename = "uidMappings", default, skip_serializing_if = "Vec::is_empty")]
    pub uid_mappings: Vec<OciIdMapping>,
    #[serde(rename = "gidMappings", default, skip_serializing_if = "Vec::is_empty")]
    pub gid_mappings: Vec<OciIdMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<OciLinuxDevice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<OciLinuxResources>,
}

/// Default mounts for a runnable bundle: `/proc`, `/dev`, read-only
/// `/sys`, and the tmpfs job workspace.
fn default_mounts() -> Vec<OciMount> {
    vec![
        OciMount {
            destination: "/proc".to_string(),
            mount_type: Some("proc".to_string()),
            source: Some("proc".to_string()),
            options: vec![],
        },
        OciMount {
            destination: "/dev".to_string(),
            mount_type: Some("tmpfs".to_string()),
            source: Some("tmpfs".to_string()),
            options: ["nosuid", "strictatime", "mode=755"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        },
        OciMount {
            destination: "/sys".to_string(),
            mount_type: Some("sysfs".to_string()),
            source: Some("sysfs".to_string()),
            options: ["nosuid", "noexec", "nodev", "ro"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        },
        OciMount {
            destination: OCI_WORKDIR.to_string(),
            mount_type: Some("tmpfs".to_string()),
            source: Some("tmpfs".to_string()),
            options: ["nosuid", "nodev", "mode=755"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        },
    ]
}

/// Caller-specified container volume (host bind).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciVolume {
    pub source: PathBuf,
    pub destination: String,
    pub readonly: bool,
}

/// Job environment cgroup caps: always `MEMORY_LIMIT`
/// (bytes), plus `CPU_WEIGHT` when a weight is configured.
/// Pure.
pub fn runtime_memory_env(
    memory_max_bytes: u64,
    cpu_weight: Option<u64>,
) -> Vec<(&'static str, String)> {
    let mut env = vec![("MEMORY_LIMIT", memory_max_bytes.to_string())];
    if let Some(weight) = cpu_weight {
        env.push(("CPU_WEIGHT", weight.to_string()));
    }
    env
}

/// Validate a cpuset list (`0-3,8`): non-empty, digits with
/// `,`/`-` separators only, no empty/malformed/inverted
/// ranges. Pure; mirrors the cgroup mask rule.
fn validate_cpuset_list(list: &str, field: &str) -> Result<(), String> {
    let trimmed = list.trim();
    if trimmed.is_empty() {
        return Err(format!("container {field} cpuset must not be empty"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b',' || b == b'-')
    {
        return Err(format!(
            "container {field} cpuset '{list}' has escaped characters"
        ));
    }
    for part in trimmed.split(',') {
        if let Some((lo, hi)) = part.split_once('-') {
            let (lo, hi): (u32, u32) = match (lo.parse(), hi.parse()) {
                (Ok(lo), Ok(hi)) => (lo, hi),
                _ => {
                    return Err(format!(
                        "container {field} cpuset '{list}' has a malformed range"
                    ));
                }
            };
            if lo > hi {
                return Err(format!(
                    "container {field} cpuset '{list}' has an inverted range"
                ));
            }
        } else if part.parse::<u32>().is_err() {
            return Err(format!(
                "container {field} cpuset '{list}' has a malformed cpu"
            ));
        }
    }
    Ok(())
}

impl OciBundleSpec {
    /// Minimal runnable bundle: entrypoint argv + env, cwd `/workspace`,
    /// rootless userns mapped 1:1 to the invoker, default mounts,
    /// read-only rootfs, no resource limits (see [`with_limits`](Self::with_limits)).
    /// Networking defaults to the host namespace (docker parity for
    /// CI workloads; the [`EgressGuard`](crate::egress::EgressGuard)
    /// filters host egress) — see
    /// [`with_offline_network`](Self::with_offline_network) for
    /// loopback-only isolation.
    pub fn new(args: Vec<String>, env: Vec<String>) -> Self {
        let (uid, gid) = invoker_ids();
        Self {
            oci_version: OCI_SPEC_VERSION.to_string(),
            process: OciProcess {
                user: OciUser { uid: 0, gid: 0 },
                args,
                env,
                cwd: OCI_WORKDIR.to_string(),
                terminal: false,
                no_new_privileges: true,
            },
            root: OciRoot {
                path: "rootfs".to_string(),
                readonly: true,
            },
            hostname: "runner-job".to_string(),
            mounts: default_mounts(),
            annotations: HashMap::new(),
            linux: OciLinux {
                namespaces: ["pid", "mount", "ipc", "uts", "user"]
                    .into_iter()
                    .map(|ns| OciNamespace {
                        ns_type: ns.to_string(),
                    })
                    .collect(),
                uid_mappings: vec![OciIdMapping {
                    container_id: 0,
                    host_id: uid,
                    size: 1,
                }],
                gid_mappings: vec![OciIdMapping {
                    container_id: 0,
                    host_id: gid,
                    size: 1,
                }],
                devices: Vec::new(),
                resources: None,
            },
            hooks: None,
        }
    }

    /// Loopback-only isolation: `true` confines the container to
    /// a fresh network namespace holding only the `lo` interface (no
    /// veth is ever provisioned, so nothing leaves the box);
    /// `false` shares the host namespace (the default). Idempotent
    /// in both directions; the canonical namespace order is kept.
    /// Note: a fresh netns starts with `lo` down — workloads needing
    /// loopback must bring it up (a prestart hook lands with the
    /// runtime integration that needs it).
    pub fn with_offline_network(mut self, offline: bool) -> Self {
        self.linux.namespaces.retain(|ns| ns.ns_type != "network");
        if offline {
            // Canonical position: pid, network, mount, ...
            let at = self
                .linux
                .namespaces
                .iter()
                .position(|ns| ns.ns_type == "pid")
                .map(|i| i + 1)
                .unwrap_or(0);
            self.linux.namespaces.insert(
                at,
                OciNamespace {
                    ns_type: "network".to_string(),
                },
            );
        }
        self
    }

    /// Extra bind mount (host `source` → container `destination`).
    /// Sensitive host sources fail closed under the strict
    /// user-volume policy (shared roots plus the Windows user
    /// profile tree); the destination is container-namespaced and
    /// must be absolute.
    pub fn with_mount(
        self,
        source: &Path,
        destination: &str,
        readonly: bool,
    ) -> Result<Self, String> {
        self.with_mount_traced(source, destination, readonly, |_| {})
    }

    /// [`with_mount`](Self::with_mount) with step reporting: the
    /// traced validator calls `on_step` for each prefix probed and
    /// each link traversed (wired to the validation [`Breadcrumb`]
    /// on the async path).
    pub(crate) fn with_mount_traced<F>(
        self,
        source: &Path,
        destination: &str,
        readonly: bool,
        mut on_step: F,
    ) -> Result<Self, String>
    where
        F: FnMut(TracedStep),
    {
        self.with_mount_traced_gated(
            source,
            destination,
            readonly,
            |step| {
                on_step(step);
                Ok(())
            },
            |_| Ok(()),
        )
    }

    /// [`with_mount_traced`](Self::with_mount_traced) with a
    /// pre-probe target gate: `on_target` admits each revealed
    /// symlink destination before the walk touches it, so fresh
    /// aliases into a stalled target refuse or defer instead of
    /// entering blocking probes.
    pub(crate) fn with_mount_traced_gated<F, G>(
        mut self,
        source: &Path,
        destination: &str,
        readonly: bool,
        on_step: F,
        on_target: G,
    ) -> Result<Self, String>
    where
        F: FnMut(TracedStep) -> Result<(), TargetHalt>,
        G: FnMut(&Path) -> Result<(), TargetHalt>,
    {
        validate_user_volume_source_traced_gated(source, on_step, on_target, cfg!(windows))?;
        if !destination.starts_with('/') {
            return Err(format!(
                "container mount destination must be absolute, got '{destination}'"
            ));
        }
        let mut options = vec!["rbind".to_string()];
        if readonly {
            options.push("ro".to_string());
        }
        self.mounts.push(OciMount {
            destination: destination.to_string(),
            mount_type: Some("bind".to_string()),
            source: Some(source.display().to_string()),
            options,
        });
        Ok(self)
    }

    /// cgroup v2 limits: CPU weight (1–10000) + memory max in bytes.
    /// Out-of-range values fail closed rather than emitting an
    /// invalid bundle.
    pub fn with_limits(mut self, cpu_weight: u64, memory_max_bytes: u64) -> Result<Self, String> {
        if !(1..=10000).contains(&cpu_weight) {
            return Err(format!(
                "container cpu weight must be 1-10000, got {cpu_weight}"
            ));
        }
        if memory_max_bytes == 0 || memory_max_bytes > i64::MAX as u64 {
            return Err(format!(
                "container memory max must be 1-{} bytes, got {memory_max_bytes}",
                i64::MAX as u64
            ));
        }
        let (cpu, pids, devices) = self.linux.resources.as_ref().map_or_else(
            || (OciLinuxCpu::default(), None, Vec::new()),
            |resources| {
                (
                    resources.cpu.clone().unwrap_or_default(),
                    resources.pids.clone(),
                    resources.devices.clone(),
                )
            },
        );
        // Merge: placement (`cpus`/`mems`/`period`) set by an
        // earlier builder survives, so call order against
        // `with_cpuset`/`with_cpu_period_us` never matters.
        let mut cpu = cpu;
        cpu.weight = Some(cpu_weight);
        let mut memory = self
            .linux
            .resources
            .as_ref()
            .and_then(|resources| resources.memory.clone())
            .unwrap_or_default();
        // An earlier `with_memory_qos` swap below the new limit
        // would silently unbind the cap: fail closed instead.
        if memory
            .swap
            .is_some_and(|swap| swap < memory_max_bytes as i64)
        {
            return Err(format!(
                "container memory limit {memory_max_bytes} exceeds configured swap {}",
                memory.swap.unwrap_or(0)
            ));
        }
        memory.limit = Some(memory_max_bytes as i64);
        self.linux.resources = Some(OciLinuxResources {
            cpu: Some(cpu),
            memory: Some(memory),
            pids,
            devices,
        });
        Ok(self)
    }

    /// Set OCI `memory.reservation` (`memory.low`) and/or
    /// `memory.swap` (total memory+swap). `None` leaves that key
    /// unset; `swap` below the configured `limit` (or negative
    /// values) fails closed. Merges, so call order against
    /// [`with_limits`](Self::with_limits) never matters.
    pub fn with_memory_qos(
        mut self,
        reservation_bytes: Option<i64>,
        swap_total_bytes: Option<i64>,
    ) -> Result<Self, String> {
        if reservation_bytes.is_some_and(|v| v < 0) {
            return Err("container memory reservation must be >= 0".to_string());
        }
        if swap_total_bytes.is_some_and(|v| v < 0) {
            return Err("container memory swap must be >= 0".to_string());
        }
        let limit = self
            .linux
            .resources
            .as_ref()
            .and_then(|resources| resources.memory.as_ref())
            .and_then(|memory| memory.limit);
        if let (Some(swap), Some(limit)) = (swap_total_bytes, limit) {
            if swap < limit {
                return Err(format!(
                    "container memory swap {swap} is below limit {limit}"
                ));
            }
        }
        let resources = self.linux.resources.get_or_insert(OciLinuxResources {
            cpu: None,
            memory: None,
            pids: None,
            devices: Vec::new(),
        });
        let memory = resources.memory.get_or_insert_with(OciLinuxMemory::default);
        if reservation_bytes.is_some() {
            memory.reservation = reservation_bytes;
        }
        if swap_total_bytes.is_some() {
            memory.swap = swap_total_bytes;
        }
        Ok(self)
    }

    /// Cap one `tmpfs` mount (`/tmp`, `/dev/shm`) with
    /// `size=<max_bytes>` so tmpfs fill returns `ENOSPC`
    /// instead of OOM-killing the sandbox. Unknown
    /// destinations, non-`tmpfs` mounts, and zero caps fail
    /// closed; an existing `size=` option is replaced.
    pub fn with_bounded_tmpfs(mut self, mount_dest: &str, max_bytes: u64) -> Result<Self, String> {
        if max_bytes == 0 {
            return Err("tmpfs bound must be at least 1 byte".to_string());
        }
        let mount = self
            .mounts
            .iter_mut()
            .find(|mount| mount.destination == mount_dest)
            .ok_or_else(|| format!("no such container mount: {mount_dest:?}"))?;
        if mount.mount_type.as_deref() != Some("tmpfs") {
            return Err(format!("container mount {mount_dest:?} is not tmpfs"));
        }
        mount.options.retain(|opt| !opt.starts_with("size="));
        mount.options.push(format!("size={max_bytes}"));
        Ok(self)
    }

    /// Pin container CPUs/NUMA nodes (OCI `cpus`/`mems`
    /// cpusets, `0-3,8` syntax). `None` leaves that cpuset
    /// unset; empty or malformed lists fail closed. Merges
    /// with existing weight/period, so call order against
    /// [`with_limits`](Self::with_limits) never matters.
    pub fn with_cpuset(mut self, cpus: Option<&str>, mems: Option<&str>) -> Result<Self, String> {
        if let Some(cpus) = cpus {
            validate_cpuset_list(cpus, "cpus")?;
        }
        if let Some(mems) = mems {
            validate_cpuset_list(mems, "mems")?;
        }
        let resources = self.linux.resources.get_or_insert(OciLinuxResources {
            cpu: None,
            memory: None,
            pids: None,
            devices: Vec::new(),
        });
        let cpu = resources.cpu.get_or_insert_with(OciLinuxCpu::default);
        if let Some(cpus) = cpus {
            cpu.cpus = Some(cpus.trim().to_string());
        }
        if let Some(mems) = mems {
            cpu.mems = Some(mems.trim().to_string());
        }
        Ok(self)
    }

    /// Set the OCI CFS `period` (`10_000` us low-latency or
    /// `100_000` us default — the only periods the slice
    /// enforcer accepts, so bundle and slice can never
    /// disagree). Merges with existing weight/cpusets.
    pub fn with_cpu_period_us(mut self, period_us: u64) -> Result<Self, String> {
        if period_us != 10_000 && period_us != 100_000 {
            return Err(format!(
                "container cpu period must be 10000 or 100000 us, got {period_us}"
            ));
        }
        let resources = self.linux.resources.get_or_insert(OciLinuxResources {
            cpu: None,
            memory: None,
            pids: None,
            devices: Vec::new(),
        });
        resources
            .cpu
            .get_or_insert_with(OciLinuxCpu::default)
            .period = Some(period_us);
        Ok(self)
    }

    /// Cap container processes (fork-bomb ceiling; must be
    /// positive). Merges with any existing cpu/memory limits, so
    /// call order against [`with_limits`](Self::with_limits) never
    /// matters.
    pub fn with_pids_limit(mut self, limit: i64) -> Result<Self, String> {
        if limit <= 0 {
            return Err(format!(
                "container pids limit must be positive, got {limit}"
            ));
        }
        let resources = self.linux.resources.get_or_insert(OciLinuxResources {
            cpu: None,
            memory: None,
            pids: None,
            devices: Vec::new(),
        });
        resources.pids = Some(OciLinuxPids { limit: Some(limit) });
        Ok(self)
    }

    /// Expose verified host devices: appends `linux.devices[]`
    /// entries plus cgroup rules with a leading default-deny
    /// (`allow: false, access: "rwm"`) followed by one exact allow
    /// per device (type, major, minor, access). Empty input is a
    /// no-op (serialization stays byte-identical without devices);
    /// repeated calls extend without duplicating the deny rule.
    /// Merges with existing cpu/memory/pids limits, so call order
    /// against [`with_limits`](Self::with_limits) never matters.
    pub fn with_devices(
        mut self,
        devices: &[OciLinuxDevice],
        access: &str,
    ) -> Result<Self, String> {
        if devices.is_empty() {
            return Ok(self);
        }
        if access.trim().is_empty() || !access.bytes().all(|b| matches!(b, b'r' | b'w' | b'm')) {
            return Err(format!(
                "container device access must be a non-empty r/w/m combination, got '{access}'"
            ));
        }
        for device in devices {
            if device.path.trim().is_empty() || !device.path.starts_with('/') {
                return Err(format!(
                    "container device path must be absolute, got '{}'",
                    device.path
                ));
            }
            if device.device_type != "c" && device.device_type != "b" {
                return Err(format!(
                    "container device type must be 'c' or 'b', got '{}'",
                    device.device_type
                ));
            }
            if device.major < 0 || device.minor < 0 {
                return Err(format!(
                    "container device major/minor must be non-negative, got {}:{}",
                    device.major, device.minor
                ));
            }
        }
        let resources = self.linux.resources.get_or_insert(OciLinuxResources {
            cpu: None,
            memory: None,
            pids: None,
            devices: Vec::new(),
        });
        // Leading default-deny, exactly once across calls.
        if resources.devices.iter().all(|rule| rule.allow) {
            resources.devices.insert(
                0,
                OciLinuxDeviceCgroup {
                    allow: false,
                    device_type: None,
                    major: None,
                    minor: None,
                    access: "rwm".to_string(),
                },
            );
        }
        for device in devices {
            resources.devices.push(OciLinuxDeviceCgroup {
                allow: true,
                device_type: Some(device.device_type.clone()),
                major: Some(device.major),
                minor: Some(device.minor),
                access: access.to_string(),
            });
            self.linux.devices.push(device.clone());
        }
        Ok(self)
    }

    /// Attach validated `createContainer` hooks from CDI
    /// selection ([`CdiSelection`](cdi::CdiSelection)). Empty
    /// input leaves the spec byte-identical (no `hooks` key at
    /// all); repeated calls extend. Defense in depth: paths must
    /// still be absolute and timeouts positive, so a future
    /// caller can never smuggle an unvalidated hook through this
    /// builder.
    pub fn with_hooks(mut self, hooks: &[OciHook]) -> Result<Self, String> {
        if hooks.is_empty() {
            return Ok(self);
        }
        for hook in hooks {
            if hook.path.trim().is_empty() || !hook.path.starts_with('/') {
                return Err(format!(
                    "container hook path must be absolute, got '{}'",
                    hook.path
                ));
            }
            if hook.timeout.is_some_and(|t| t <= 0) {
                return Err(format!(
                    "container hook timeout must be positive, got '{}'",
                    hook.path
                ));
            }
        }
        let section = self.hooks.get_or_insert(OciHooks {
            create_container: Vec::new(),
        });
        section.create_container.extend(hooks.iter().cloned());
        Ok(self)
    }

    /// Opt in to user-namespace root for persisted sandboxes: map
    /// container `0..count` onto the validated subordinate range
    /// (`uid_start..`, `gid_start..`). Every range must be
    /// unprivileged (`start >= 1000`), non-empty, and
    /// overflow-safe; anything else fails closed with the 1:1
    /// caller mapping untouched. UID and GID are independent ID
    /// spaces, so equal ranges (standard `/etc/subuid` +
    /// `/etc/subgid` share `100000:65536`) are accepted.
    pub fn with_userns_root_mapping(
        mut self,
        uid_start: u32,
        gid_start: u32,
        count: u32,
    ) -> Result<Self, String> {
        if count == 0 {
            return Err("userns root mapping count must be > 0".to_string());
        }
        for (label, start) in [("uid_start", uid_start), ("gid_start", gid_start)] {
            if start < 1000 {
                return Err(format!(
                    "userns root mapping {label} {start} must be >= 1000"
                ));
            }
            start
                .checked_add(count)
                .ok_or_else(|| format!("userns root mapping {label} range overflows u32"))?;
        }
        self.linux.uid_mappings = vec![OciIdMapping {
            container_id: 0,
            host_id: uid_start,
            size: count,
        }];
        self.linux.gid_mappings = vec![OciIdMapping {
            container_id: 0,
            host_id: gid_start,
            size: count,
        }];
        Ok(self)
    }

    /// Opt in to a writable persistent rootfs for machine slots.
    /// The directory must exist, must not be a symlink, and must
    /// pass the sensitive-host-path gate; anything else fails
    /// closed with `readonly: true` untouched.
    pub fn with_writable_persistent_rootfs(mut self, rootfs_dir: &Path) -> Result<Self, String> {
        if std::fs::symlink_metadata(rootfs_dir)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!(
                "persistent rootfs must not be a symlink: {}",
                rootfs_dir.display()
            ));
        }
        if !rootfs_dir.is_dir() {
            return Err(format!(
                "persistent rootfs is not a directory: {}",
                rootfs_dir.display()
            ));
        }
        validate_no_sensitive_mount(&[rootfs_dir])?;
        self.root.path = rootfs_dir.to_string_lossy().into_owned();
        self.root.readonly = false;
        Ok(self)
    }

    /// Mount isolated service-supervision scratch: container `/run`
    /// and `/tmp` as `tmpfs` (capped at `tmpfs_mb` MiB each,
    /// `nosuid,nodev`, `/tmp` additionally `noexec`). Refuses a zero
    /// cap fail-closed.
    pub fn with_service_runtime_mounts(mut self, tmpfs_mb: usize) -> Result<Self, String> {
        if tmpfs_mb == 0 {
            return Err("service runtime tmpfs cap must be > 0 MiB".to_string());
        }
        let size = format!("size={tmpfs_mb}M");
        for (destination, extra) in [("/run", "mode=755"), ("/tmp", "noexec,mode=1777")] {
            self.mounts.retain(|mount| mount.destination != destination);
            let mut options = vec!["nosuid".to_string(), "nodev".to_string(), size.clone()];
            options.extend(extra.split(',').map(str::to_string));
            self.mounts.push(OciMount {
                destination: destination.to_string(),
                mount_type: Some("tmpfs".to_string()),
                source: Some("tmpfs".to_string()),
                options,
            });
        }
        Ok(self)
    }

    /// Serialize to the bundle `config.json` value.
    pub fn to_json(&self) -> Result<serde_json::Value, String> {
        serde_json::to_value(self).map_err(|e| format!("cannot encode bundle spec: {e}"))
    }

    /// Attach caller-specified volumes (each validated like
    /// [`with_mount`](Self::with_mount): sensitive host sources fail
    /// closed before anything is written or spawned).
    pub fn with_volumes(mut self, volumes: &[OciVolume]) -> Result<Self, String> {
        for volume in volumes {
            self = self.with_mount(&volume.source, &volume.destination, volume.readonly)?;
        }
        Ok(self)
    }
}

/// Parse one `-v/--volume` spec (`host:container[:ro|rw]`) into
/// a bind volume. Syntax-only: sensitive-source policy enforces
/// later at [`OciBundleSpec::with_mount`]. Windows drive letters (`C:\…`)
/// are honored; anything else with a stray `:` fails closed (same
/// quirk as docker `-v`).
pub fn parse_volume_spec(spec: &str) -> Result<OciVolume, String> {
    let invalid = || format!("invalid volume spec '{spec}' (want host:container[:ro|rw])");
    // Peel a Windows drive prefix so its colon never splits.
    let bytes = spec.as_bytes();
    let (drive, rest) = if bytes.len() > 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        spec.split_at(2)
    } else {
        ("", spec)
    };
    let mut parts = rest.split(':');
    let host = parts.next().ok_or_else(&invalid)?;
    let container = parts.next().ok_or_else(&invalid)?;
    let opts = parts.next().unwrap_or("rw");
    if parts.next().is_some() {
        return Err(invalid());
    }
    if host.is_empty() || container.is_empty() {
        return Err(invalid());
    }
    if !container.starts_with('/') {
        return Err(format!(
            "invalid volume spec '{spec}': container path must be absolute"
        ));
    }
    let readonly = match opts {
        "ro" => true,
        "rw" => false,
        _ => {
            return Err(format!(
                "invalid volume spec '{spec}': options must be ro|rw, got '{opts}'"
            ));
        }
    };
    Ok(OciVolume {
        source: PathBuf::from(format!("{drive}{host}")),
        destination: container.to_string(),
        readonly,
    })
}

/// Resolve the container image: explicit flag first, config default
/// second, fail closed when both are missing or blank.
pub fn resolve_container_image(
    flag: Option<&str>,
    config: &runner_core::config::SandboxContainerConfig,
) -> Result<String, String> {
    flag.map(str::trim)
        .filter(|flag| !flag.is_empty())
        .map(str::to_string)
        .or_else(|| config.default_image.clone())
        .filter(|image| !image.trim().is_empty())
        .ok_or_else(|| {
            "container execution requires an image (--image or [sandbox.container] default_image)"
                .to_string()
        })
}

/// Ring capacity for container stdio capture (tail only; the live
/// streams always go to our own stdout/stderr).
const RING_CAP_BYTES: usize = 32 * 1024;
/// Grace drain between SIGTERM and SIGKILL on timeout (unix
/// escalation only; Windows kills directly).
#[cfg(unix)]
const TIMEOUT_GRACE: std::time::Duration = std::time::Duration::from_secs(4);
/// Bound on the force-delete step so a wedged runtime cannot hang teardown.
const TEARDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

type OutputRing = std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<u8>>>;

/// Unique container id (`oci-<pid>-<n>`: runc-safe charset).
fn next_container_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "oci-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// Host environment as `K=V` pairs (lossy: containers take bytes).
fn host_env() -> Vec<String> {
    std::env::vars_os()
        .map(|(key, value)| format!("{}={}", key.to_string_lossy(), value.to_string_lossy()))
        .collect()
}

/// Engine-stem gate: `podman`/`docker` manage their own image
/// storage and are never dispatched as OCI runtimes (ephemeral or
/// persistent); standalone runtimes (`crun`/`runc`/`youki`, plus
/// unknown overrides assumed compatible) pass.
fn refuse_engine_runtime(runtime: &Path) -> Result<(), String> {
    if let Some(stem) = runtime.file_stem().and_then(|stem| stem.to_str()) {
        if stem == "podman" || stem == "docker" {
            return Err(format!(
                "OCI runtime '{stem}' is a container engine: engines manage their own image storage and are not dispatched yet; override [sandbox.container] runtime_path with crun/runc/youki"
            ));
        }
    }
    Ok(())
}

/// Runtime CLI argv for one bundle: standalone runtimes share the
/// `run --bundle <dir> <id>` shape (unknown override binaries are
/// assumed compatible); engine CLIs (`podman`/`docker`) manage their
/// own storage and fail closed with a deferral diagnostic.
fn runtime_argv(runtime: &Path, bundle: &Path, id: &str) -> Result<Vec<String>, String> {
    refuse_engine_runtime(runtime)?;
    Ok(vec![
        runtime.display().to_string(),
        "run".to_string(),
        "--bundle".to_string(),
        bundle.display().to_string(),
        id.to_string(),
    ])
}

/// Assemble one ephemeral bundle: `<parent>/<id>/` with `config.json`
/// plus a minimal `rootfs/` directory (image population lands with
/// the engine flows; Phase 2 verifies lifecycle, not payloads).
fn assemble_bundle_at(parent: &Path, id: &str, spec: &OciBundleSpec) -> Result<PathBuf, String> {
    // The id is a single leaf: empty/dotted/multi-segment ids
    // would stage into `parent` itself or escape it.
    if id.is_empty() || id == "." || id == ".." || id.contains('/') || id.contains('\\') {
        return Err(format!(
            "refusing to stage bundle: invalid bundle id {id:?} (must be a single non-empty path segment)"
        ));
    }
    let dir = parent.join(id);
    // Consistency with workspace create/scrub: a `..` bundle path
    // must fail here, before creation, or teardown could never
    // clean what setup built.
    if contains_parent_dir(&dir) {
        return Err(format!(
            "refusing to stage bundle {}: parent references (..) are never staged into job bundles",
            dir.display()
        ));
    }
    validate_no_sensitive_mount(&[&dir])?;
    create_owned_dir(&dir)
        .map_err(|e| format!("cannot stage container bundle {}: {e}", dir.display()))?;
    create_owned_dir(&dir.join("rootfs"))
        .map_err(|e| format!("cannot stage container bundle {}: {e}", dir.display()))?;
    let config = spec
        .to_json()
        .and_then(|json| serde_json::to_string_pretty(&json).map_err(|e| e.to_string()))
        .map_err(|e| format!("cannot encode bundle spec: {e}"))?;
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("config.json"))
            .map_err(|e| format!("cannot write bundle config {}: {e}", dir.display()))?;
        file.write_all(config.as_bytes())
            .map_err(|e| format!("cannot write bundle config {}: {e}", dir.display()))?;
    }
    Ok(dir)
}

/// RAII bundle guard: explicit async teardown runs on every normal
/// exit path; `Drop` is the panic/early-return backstop (sync,
/// fire-and-forget — never waits, never panics).
struct OciBundleGuard {
    runtime: PathBuf,
    id: String,
    dir: Option<PathBuf>,
}

impl OciBundleGuard {
    fn new(runtime: PathBuf, id: String, dir: PathBuf) -> Self {
        Self {
            runtime,
            id,
            dir: Some(dir),
        }
    }

    /// Force-delete the container (bounded), then cryptographically
    /// scrub the workspace and remove the bundle (same guarantee as
    /// process-tier workspaces). Idempotent: safe on every exit path.
    async fn teardown(&mut self) {
        let Some(dir) = self.dir.take() else {
            return;
        };
        let mut delete = tokio::process::Command::new(&self.runtime);
        delete
            .args(["delete", "--force", self.id.as_str()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let _ = tokio::time::timeout(TEARDOWN_TIMEOUT, async {
            crate::worker::spawn_with_busy_retry(&mut delete)
                .await?
                .wait()
                .await
        })
        .await;
        crate::mounts::scrub_workspace(&dir);
    }
}

impl Drop for OciBundleGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take() {
            let _ = std::process::Command::new(&self.runtime)
                .args(["delete", "--force", self.id.as_str()])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            crate::mounts::scrub_workspace(&dir);
        }
    }
}

/// Pump one pipe to our own stdio plus the shared tail ring.
async fn pump_pipe<R, W>(mut reader: R, mut sink: W, ring: OutputRing)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let _ = sink.write_all(&buf[..n]).await;
                if let Ok(mut ring) = ring.lock() {
                    ring.extend(buf[..n].iter().copied());
                    while ring.len() > RING_CAP_BYTES {
                        ring.pop_front();
                    }
                }
            }
            Err(_) => break,
        }
    }
}

/// Timeout escalation: polite SIGTERM + grace drain, then a
/// runtime-level `kill KILL` plus group SIGKILL and a direct child
/// kill (best-effort at every step; Windows has no SIGTERM so it
/// kills directly). Unix signals target the child's process group
/// (fresh per spawn, so only our tree): orphaned grandchildren die
/// with it instead of wedging the stdio pumps on held pipes.
async fn escalate_timeout(child: &mut tokio::process::Child, runtime: &Path, id: &str) {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            // Recheck liveness first: never signal a possibly
            // recycled pid when the child already reaped.
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            // Negative pid = process group (fresh group per spawn).
            let group = nix::unistd::Pid::from_raw(-(pid as i32));
            let _ = nix::sys::signal::kill(group, nix::sys::signal::Signal::SIGTERM);
            if tokio::time::timeout(TIMEOUT_GRACE, child.wait())
                .await
                .is_ok()
            {
                return;
            }
            let mut kill = tokio::process::Command::new(runtime);
            kill.args(["kill", id, "KILL"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true);
            let _ = tokio::time::timeout(TIMEOUT_GRACE, async {
                crate::worker::spawn_with_busy_retry(&mut kill)
                    .await?
                    .wait()
                    .await
            })
            .await;
            let _ = nix::sys::signal::kill(group, nix::sys::signal::Signal::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (runtime, id);
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Launch parameters for one container execution, assembled by
/// the CLI (`--image`, `--volume`, `--no-network`) or the MCP agent
/// from tool args plus config fallbacks.
#[derive(Debug, Clone)]
pub struct ContainerLaunch {
    pub runtime_override: Option<PathBuf>,
    pub command: Vec<String>,
    pub timeout: std::time::Duration,
    pub volumes: Vec<OciVolume>,
    pub network_egress_filtering: bool,
    /// Optional per-sandbox egress profile. `None` keeps the existing
    /// [`Self::network_egress_filtering`] path.
    pub network_profile: Option<crate::network::NetworkProfile>,
    /// Resolved image reference (flag over config default); empty
    /// fails closed at launch.
    pub image: String,
    pub no_network: bool,
    /// Container environment (`None` inherits the host).
    pub env: Option<Vec<String>>,
    /// Pull the image and unpack layers into the bundle rootfs
    /// (`false` keeps the minimal rootfs: hermetic tests and the
    /// config opt-out; production resolves this from config,
    /// default true).
    pub auto_pull: bool,
    /// Layer cache root override (`None` uses the default dir).
    pub layer_cache_dir: Option<PathBuf>,
    /// Storage GC policy for pre-pull eviction (`None` skips the
    /// hook: hermetic tests; production resolves from config).
    pub gc_policy: Option<gc::GcPolicy>,
    /// Requested CDI GPU device IDs (`kind=name`, bare names,
    /// or `all`; empty requests no GPU).
    pub gpus: Vec<String>,
    /// Request `/dev/kvm` exposure (verified char 10:232).
    pub kvm: bool,
    /// KVM node override (`None` uses `/dev/kvm`; hermetic tests
    /// point here at a `TempDir`).
    pub kvm_path: Option<PathBuf>,
    /// Strict device isolation: refuse launch unless every
    /// requested GPU/KVM device verifies (non-strict warns and
    /// proceeds unisolated).
    pub strict_devices: bool,
    /// CDI spec search roots (`None` uses [`cdi::DEFAULT_CDI_DIRS`]).
    pub cdi_dirs: Option<Vec<PathBuf>>,
}

impl Default for ContainerLaunch {
    fn default() -> Self {
        Self {
            runtime_override: None,
            command: Vec::new(),
            timeout: std::time::Duration::from_secs(60),
            volumes: Vec::new(),
            network_egress_filtering: false,
            network_profile: None,
            image: String::new(),
            no_network: false,
            env: None,
            auto_pull: false,
            layer_cache_dir: None,
            gc_policy: None,
            gpus: Vec::new(),
            kvm: false,
            kvm_path: None,
            strict_devices: false,
            cdi_dirs: None,
        }
    }
}

/// Captured container result (MCP path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Per-stream capture cap (agents get bounded payloads).
const CAPTURE_CAP_BYTES: usize = 1024 * 1024;

/// Collect a pipe to bytes, capped: past the cap the reader keeps
/// draining (a capped stream must never backpressure the pump into
/// a false timeout).
async fn collect_capped<R>(mut reader: R, cap: usize) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    use tokio::io::AsyncReadExt;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    out.extend_from_slice(&buf[..n.min(cap - out.len())]);
                }
            }
            Err(_) => break,
        }
    }
    out
}

/// Wait with timeout escalation; returns the exit status (never hangs
/// past timeout+grace+kill). Shared by both supervision modes.
async fn wait_supervised(
    child: &mut tokio::process::Child,
    runtime: &Path,
    id: &str,
    timeout: std::time::Duration,
) -> Result<std::process::ExitStatus, String> {
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => Ok(status),
        Ok(Err(e)) => Err(format!("container wait failed: {e}")),
        Err(_) => {
            escalate_timeout(child, runtime, id).await;
            Err(format!("container timed out after {}s", timeout.as_secs()))
        }
    }
}

/// Supervise one running container: stream stdio live, enforce the
/// timeout, propagate the exit code. Pumps always join before
/// returning so no output or task is orphaned.
async fn supervise_container(
    child: &mut tokio::process::Child,
    runtime: &Path,
    id: &str,
    timeout: std::time::Duration,
) -> Result<i32, String> {
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        return Err("container stdio pipes unavailable".to_string());
    };
    let ring: OutputRing = std::sync::Arc::new(std::sync::Mutex::new(Default::default()));
    let out_pump = tokio::spawn(pump_pipe(out, tokio::io::stdout(), ring.clone()));
    let err_pump = tokio::spawn(pump_pipe(err, tokio::io::stderr(), ring.clone()));
    let status = match wait_supervised(child, runtime, id, timeout).await {
        Ok(status) => status,
        Err(e) => {
            let _ = tokio::join!(out_pump, err_pump);
            return Err(e);
        }
    };
    let _ = tokio::join!(out_pump, err_pump);
    let code = status.code().unwrap_or(1);
    if code != 0 {
        if let Ok(ring) = ring.lock() {
            if !ring.is_empty() {
                let tail: Vec<u8> = ring.iter().copied().collect();
                eprintln!(
                    "runner: container exited {code}; last output:\n{}",
                    String::from_utf8_lossy(&tail)
                );
            }
        }
    }
    Ok(code)
}

/// Supervise one running container with captured (not inherited)
/// stdio for the MCP path. Collectors drain concurrently with the
/// pumps so a chatty container can never deadlock the capture.
async fn supervise_container_captured(
    child: &mut tokio::process::Child,
    runtime: &Path,
    id: &str,
    timeout: std::time::Duration,
) -> Result<ContainerOutput, String> {
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        return Err("container stdio pipes unavailable".to_string());
    };
    // Ring unused here (full output returns); the pumps require one.
    let ring: OutputRing = std::sync::Arc::new(std::sync::Mutex::new(Default::default()));
    let (out_sink, out_source) = tokio::io::duplex(65536);
    let (err_sink, err_source) = tokio::io::duplex(65536);
    let out_pump = tokio::spawn(pump_pipe(out, out_sink, ring.clone()));
    let err_pump = tokio::spawn(pump_pipe(err, err_sink, ring.clone()));
    let out_collect = tokio::spawn(collect_capped(out_source, CAPTURE_CAP_BYTES));
    let err_collect = tokio::spawn(collect_capped(err_source, CAPTURE_CAP_BYTES));
    let status = match wait_supervised(child, runtime, id, timeout).await {
        Ok(status) => status,
        Err(e) => {
            let _ = tokio::join!(out_pump, err_pump, out_collect, err_collect);
            return Err(e);
        }
    };
    let _ = tokio::join!(out_pump, err_pump);
    let (stdout, stderr) = tokio::join!(out_collect, err_collect);
    Ok(ContainerOutput {
        code: status.code().unwrap_or(1),
        stdout: stdout.unwrap_or_default(),
        stderr: stderr.unwrap_or_default(),
    })
}

/// Spawned container plus its teardown guard and identity.
struct LaunchedContainer {
    child: tokio::process::Child,
    guard: OciBundleGuard,
    runtime: PathBuf,
    id: String,
}

/// Volume-validation budget inside `launch_container`: a stalled
/// hard-mounted NFS/SMB source must fail the launch, never pin an
/// async runtime worker.
const VOLUME_VALIDATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Global safety ceiling on concurrent validation threads.
const MAX_TOTAL_INFLIGHT: usize = 32;

/// Per-mount-prefix cap on concurrent validations: once a stalled
/// key holds this many active (possibly hung) threads, further
/// requests under it fail closed immediately without spawning.
const MAX_STALLED_PER_KEY: usize = 2;

/// Process-wide validation semaphore (see [`MAX_TOTAL_INFLIGHT`]).
static VALIDATION_SEMAPHORE: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| {
        std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT))
    });

/// Hard cap on one egress-guard acquisition: session open plus
/// filter install completes in milliseconds when healthy; past
/// this the subsystem is hung and the launch must fail closed.
const EGRESS_ACQUIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Dedicated bound on concurrent egress-acquisition workers (kept
/// off the validation semaphore so caller permit assertions never
/// race acquisition pileup).
static EGRESS_ACQUIRE_SEMAPHORE: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)));

/// Dedicated bound on concurrent plan-discovery workers (same
/// isolation rationale: discovery pileup must never consume
/// validation permits).
static DISCOVERY_SEMAPHORE: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)));

/// Process-wide per-prefix stall tracker (see [`MAX_STALLED_PER_KEY`]).
static KEY_TRACKER: std::sync::LazyLock<std::sync::Arc<KeyTracker>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(KeyTracker::default()));

/// Live stall state: the exact-path prefix trie plus per-failed-
/// mount-domain counts of still-running timed-out workers, so
/// sibling lookups inside one dead domain stay bounded instead of
/// draining the global pool. One mutex for both halves, so every
/// transfer is atomic.
#[derive(Debug, Default)]
struct StalledState {
    trie: StalledTrie,
    domains: std::collections::HashMap<String, usize>,
}

/// Process-wide stall tracker: transient `active` counts per
/// mount fault domain plus live `stalled` state (exact-path trie
/// and failed-domain counts). Lock discipline is books ->
/// stalled -> active everywhere: books is outermost-or-alone,
/// `stalled` nests only under books, `active` nests only under
/// `stalled` (brief, never across an await). No mutex is ever
/// held across an await.
#[derive(Debug, Default)]
struct KeyTracker {
    active: std::sync::Mutex<std::collections::HashMap<String, usize>>,
    stalled: std::sync::Mutex<StalledState>,
    notify: tokio::sync::Notify,
}

/// Per-call attribution state, shared between the awaiting task and
/// the detached thread. Exactly one side settles the books: the
/// timeout path converts `Active` to `Stalled`, the thread-end
/// release drains whichever mode it finds — so a thread finishing
/// in the timeout race releases cleanly instead of double-counting.
#[derive(Debug)]
enum BooksMode {
    Active(Vec<String>),
    Stalled {
        paths: Vec<StalledPath>,
        domain: Option<String>,
    },
    Released,
}

/// Per-call books: attribution mode, the candidate's full
/// resolved path (fail-closed blame when a hang reports nothing),
/// the thread's live hang-point report, the mount table snapshot
/// (shared, zero syscalls — hang-domain resolution inside locks
/// and `Drop` never touches the fs), and a stashed deferred
/// target plan awaiting merged re-admission.
#[derive(Debug)]
struct CallBooks {
    mode: BooksMode,
    candidate: StalledPath,
    hung_prefix: Option<StalledPath>,
    mounts: std::sync::Arc<[SystemMount]>,
    deferred_target: Option<AdmissionPlan>,
}

/// Per-call admission receipt, shared between the awaiting task
/// (timeout marking) and the detached thread (release on return).
#[derive(Debug)]
struct CallGuard {
    tracker: std::sync::Arc<KeyTracker>,
    books: std::sync::Mutex<CallBooks>,
}

/// Breadcrumb handle handed to validation closures: the thread
/// reports the prefix it is currently traversing, so a timeout
/// blames the actual hang point instead of the admitted spelling.
#[derive(Debug, Clone)]
struct Breadcrumb {
    guard: std::sync::Arc<CallGuard>,
}

impl Breadcrumb {
    /// Traced-walk report: the prefix currently being probed (last
    /// report wins — a hang freezes it at the stall point).
    /// Test/simulated-path hook: ignores settled books (production
    /// walks go through [`Breadcrumb::report_step`]).
    #[cfg(test)]
    fn report_prefix(&self, path: &Path) {
        let hung = StalledPath::of(path);
        self.guard
            .books
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .hung_prefix = Some(hung);
    }

    /// Shared gated step handler: requires `Active` books, records
    /// `Prefix` and `AncestorProbe` reports as the hang point, and
    /// refuses settled stragglers — halting the walk before ANY
    /// subsequent `symlink_metadata`, `read_link`, or `canonicalize`
    /// touches released domains.
    fn report_step(&self, step: &TracedStep) -> Result<(), TargetHalt> {
        let mut books = self.guard.books.lock().unwrap_or_else(|e| e.into_inner());
        if !matches!(books.mode, BooksMode::Active(_)) {
            return Err(TargetHalt::Refused(
                "volume validation already settled; refusing to report step".to_string(),
            ));
        }
        if let TracedStep::Prefix(prefix) | TracedStep::AncestorProbe(prefix) = step {
            books.hung_prefix = Some(StalledPath::of(prefix));
        }
        Ok(())
    }

    /// Pre-probe target gate: admit the freshly revealed symlink
    /// destination before the walk touches any of its components.
    /// Calls whose books already settled (timeout/cancel won)
    /// refuse at once — stragglers never probe uncounted.
    /// Stalled targets refuse at 0ms; unheld target domains with
    /// headroom charge atomically and proceed in-thread; a full
    /// gate with live workers stashes the target plan and defers
    /// (the worker exits, the waiter re-runs merged). Pure lock
    /// discipline (books -> stalled -> active), zero I/O, never
    /// across an await — safe on the worker thread.
    fn enter_target(&self, target: &Path) -> Result<(), TargetHalt> {
        let mut books = self.guard.books.lock().unwrap_or_else(|e| e.into_inner());
        // Settled stragglers fail closed: a timeout/cancel that
        // already converted these books must never probe a newly
        // revealed target uncounted. The books lock stays held
        // through the verdict below, so the mode cannot change
        // mid-gate.
        let BooksMode::Active(domains) = &books.mode else {
            return Err(TargetHalt::Refused(
                "volume validation already settled; refusing to enter target".to_string(),
            ));
        };
        let held = domains.clone();
        // No lex-first collapse: the walk traverses the uncollapsed
        // spelling step-by-step, so intermediate climbs (e.g.
        // `c:/offline` inside `C:\links\..\offline\..\data`) must be
        // preserved and charged/checked — never collapsed away.
        // Separator conversion and case folding still apply to
        // drive/UNC spellings.
        let target_plan = AdmissionPlan::for_anchored_with(
            target,
            std::sync::Arc::clone(&books.mounts),
            false,
            host_case_insensitive(),
            cfg!(target_os = "macos"),
        );
        let is_held = |d: &String| held.iter().any(|h| h == d);
        let fresh_domains: Vec<&String> =
            target_plan.domains.iter().filter(|d| !is_held(d)).collect();
        let fresh_parents: Vec<&String> = target_plan
            .parent_mounts
            .iter()
            .filter(|d| !is_held(d))
            .collect();
        let held_charges: Vec<&String> = target_plan
            .domains
            .iter()
            .chain(target_plan.parent_mounts.iter())
            .filter(|d| is_held(d))
            .collect();
        {
            let stalled = self
                .guard
                .tracker
                .stalled
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let outcome =
                stalled
                    .trie
                    .check(&target_plan.prefix, &target_plan.parts, target_plan.rooted);
            if let Some(blame) = outcome.blame {
                return Err(TargetHalt::Refused(format!(
                    "volume validation stalled for prefix '{blame}'; refusing to launch"
                )));
            }
            if let Some(dead) = target_plan
                .domains
                .iter()
                .find(|d| stalled.domains.get(*d).copied().unwrap_or(0) >= MAX_STALLED_PER_KEY)
            {
                return Err(TargetHalt::Refused(format!(
                    "volume validation stalled for prefix '{dead}'; refusing to launch"
                )));
            }
            let mut active = self
                .guard
                .tracker
                .active
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Held charges (possibly held only as a parent mount)
            // re-verify headroom with `<=`: our own charge accounts
            // for one unit, so at-cap still proceeds.
            let held_clear = held_charges.iter().all(|d| {
                KeyTracker::live_occupancy(&active, &stalled.domains, outcome.matched_stalled, d)
                    <= MAX_STALLED_PER_KEY
            });
            let fresh_clear = fresh_domains.iter().all(|d| {
                KeyTracker::live_occupancy(&active, &stalled.domains, outcome.matched_stalled, d)
                    < MAX_STALLED_PER_KEY
            }) && fresh_parents.iter().all(|p| {
                KeyTracker::live_occupancy(&active, &stalled.domains, outcome.matched_stalled, p)
                    < MAX_STALLED_PER_KEY
            });
            if !(held_clear && fresh_clear) {
                books.deferred_target = Some(target_plan);
                return Err(TargetHalt::Deferred);
            }
            // Mode is provably still Active: the books lock has
            // been held since the entry check, so no timeout or
            // release could have converted it mid-gate.
            let BooksMode::Active(domains) = &mut books.mode else {
                unreachable!("books mode changed under held lock");
            };
            for domain in fresh_domains.iter().chain(fresh_parents.iter()) {
                *active.entry((*domain).clone()).or_default() += 1;
            }
            domains.extend(
                fresh_domains
                    .iter()
                    .chain(fresh_parents.iter())
                    .map(|d| (*d).clone()),
            );
        }
        Ok(())
    }
}

/// Releases the guard's books when the detached thread returns
/// (normal return or unwind — `Drop` runs either way).
struct ReleaseOnReturn {
    guard: std::sync::Arc<CallGuard>,
}

impl Drop for ReleaseOnReturn {
    fn drop(&mut self) {
        self.guard.release();
    }
}

/// Settles the admission when the awaiting future is dropped
/// mid-`await` (task abort or caller cancellation): converts the
/// cancellation into a timeout mark — releasing unrelated
/// `active` domains and waking waiters at once — while the
/// still-running detached thread keeps its semaphore permit until
/// [`ReleaseOnReturn`] drains `stalled`. Disarmed on every
/// settled outcome (completed, dropped-worker, timed-out, or
/// pre-spawn error); dropping disarmed is a nop.
struct CancelToStalledOnDrop {
    guard: Option<std::sync::Arc<CallGuard>>,
}

impl CancelToStalledOnDrop {
    fn armed(guard: &std::sync::Arc<CallGuard>) -> Self {
        Self {
            guard: Some(std::sync::Arc::clone(guard)),
        }
    }

    fn disarm(mut self) {
        self.guard.take();
    }
}

impl Drop for CancelToStalledOnDrop {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            guard.mark_timeout();
        }
    }
}

impl CallGuard {
    /// Timeout path: release every `active` domain charge and move
    /// the books to `Stalled`, blamed strictly on the reported
    /// hang point — or, when the thread reported nothing, on the
    /// candidate's own full path (an unattributed hang stalls its
    /// exact spelling, never siblings). Succeeded symlink
    /// traversals are never blamed. Nop when the thread already
    /// released (completion won the timeout race).
    fn mark_timeout(&self) {
        let mut books = self.books.lock().unwrap_or_else(|e| e.into_inner());
        let mode = std::mem::replace(&mut books.mode, BooksMode::Released);
        let BooksMode::Active(domains) = mode else {
            books.mode = mode;
            return;
        };
        // Blame strictly the hang point (else the candidate):
        // succeeded symlinks are healthy ancestors, never blame —
        // a link probe that ITSELF blocks already set hung_prefix
        // to the link via its Prefix report.
        let mut blamed: Vec<StalledPath> = Vec::new();
        if let Some(hung) = books.hung_prefix.clone() {
            blamed.push(hung);
        }
        if blamed.is_empty() {
            blamed.push(books.candidate.clone());
        }
        // Hang domain ONLY (traversal companions like `/tmp` release
        // immediately): hung point else candidate, resolved against
        // the books' mount snapshot — zero syscalls under locks.
        let hang_path = books
            .hung_prefix
            .clone()
            .unwrap_or_else(|| books.candidate.clone());
        let hang_comps: Vec<&str> = hang_path.components.iter().map(String::as_str).collect();
        let hang_domain = domain_for_stack(&hang_path.prefix, &hang_comps, &books.mounts);
        // Atomic active -> stalled transfer in one critical section
        // (books -> stalled -> active, matching admit): no window
        // where a concurrent admit observes zero on both tables.
        {
            let mut stalled = self
                .tracker
                .stalled
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut active = self
                .tracker
                .active
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for domain in &domains {
                KeyTracker::dec_active(&mut active, domain);
            }
            for path in &blamed {
                stalled.trie.insert(path);
            }
            if let Some(domain) = &hang_domain {
                *stalled.domains.entry(domain.clone()).or_default() += 1;
            }
        }
        books.mode = BooksMode::Stalled {
            paths: blamed,
            domain: hang_domain,
        };
        // Active counts dropped: wake waiters whose prefix condition
        // the conversion may now satisfy.
        self.tracker.notify.notify_waiters();
    }

    /// Thread-end path: idempotently drain whatever the books hold
    /// and broadcast to all waiters (releases are the capacity
    /// change; every waiter re-checks its own prefix condition).
    fn release(&self) {
        let mut books = self.books.lock().unwrap_or_else(|e| e.into_inner());
        let mode = std::mem::replace(&mut books.mode, BooksMode::Released);
        match mode {
            BooksMode::Active(domains) => {
                let mut active = self
                    .tracker
                    .active
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for domain in &domains {
                    KeyTracker::dec_active(&mut active, domain);
                }
            }
            BooksMode::Stalled { paths, domain } => {
                let mut stalled = self
                    .tracker
                    .stalled
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for path in &paths {
                    stalled.trie.remove(path);
                }
                if let Some(domain) = &domain {
                    KeyTracker::dec_stalled_domain(&mut stalled.domains, domain);
                }
            }
            BooksMode::Released => {}
        }
        self.tracker.notify.notify_waiters();
    }
}

impl KeyTracker {
    fn dec_active(active: &mut std::collections::HashMap<String, usize>, domain: &str) {
        if let Some(n) = active.get_mut(domain) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                active.remove(domain);
            }
        }
    }

    fn dec_stalled_domain(domains: &mut std::collections::HashMap<String, usize>, domain: &str) {
        if let Some(n) = domains.get_mut(domain) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                domains.remove(domain);
            }
        }
    }

    /// Combined live occupancy for one charge: active workers plus
    /// the binding stall count (failed-mount domain stalls, else
    /// matched path stalls). Fresh charges need `< MAX`; held
    /// charges re-verify with `<= MAX` (their own unit counts).
    fn live_occupancy(
        active: &std::collections::HashMap<String, usize>,
        stalled: &std::collections::HashMap<String, usize>,
        matched_stalled: usize,
        key: &str,
    ) -> usize {
        active.get(key).copied().unwrap_or(0)
            + stalled.get(key).copied().unwrap_or(0).max(matched_stalled)
    }

    /// Admit one call under `plans`, all or nothing: any traversed
    /// trie prefix with `stalled >= cap` refuses immediately (0ms,
    /// no thread), as does any plan domain whose failed-mount count
    /// reached the cap; below that, per-domain
    /// `active + max(domain stalls, matched path stalls)` plus
    /// per-parent `active + matched` must clear the cap or the
    /// call waits for a release, bounded by `deadline` (at most 2
    /// workers ever hold permits for one path, mount, or traversed
    /// parent). Matched counts scope per key to the plans that own
    /// it — never a global max over the set. Takes the cumulative
    /// plan set (initial plus
    /// deferred targets): every walk checked, domains and parents
    /// unioned and charged once, all-or-nothing. The stalled check
    /// and the capacity charge hold both locks together so a stall
    /// landing between them cannot slip an admission through.
    async fn admit(
        self: &std::sync::Arc<Self>,
        plans: &[AdmissionPlan],
        deadline: std::time::Instant,
    ) -> Result<std::sync::Arc<CallGuard>, String> {
        let Some(deepest) = plans.last() else {
            return Err("volume validation refused: empty admission set".to_string());
        };
        // Union domains + parent mounts, deduplicated (a
        // twice-deferred target must not double-charge). Domains
        // carry quarantine verdicts; parents carry capacity only.
        let mut domains_union: Vec<&String> = plans.iter().flat_map(|p| p.domains.iter()).collect();
        domains_union.sort();
        domains_union.dedup();
        let mut parents_union: Vec<&String> = plans
            .iter()
            .flat_map(|p| p.parent_mounts.iter())
            .filter(|p| !domains_union.contains(p))
            .collect();
        parents_union.sort();
        parents_union.dedup();
        loop {
            // Pin the waiter BEFORE checking: a release landing
            // between the check and the wait must still wake us
            // (`notify_waiters` only reaches currently pinned
            // waiters — an unpinned check-then-wait would silently
            // sleep through it until the deadline).
            let notified = self.notify.notified();
            {
                let stalled = self.stalled.lock().unwrap_or_else(|e| e.into_inner());
                // Per-plan trie outcomes: blame refuses the whole call
                // (all-or-nothing), but matched counts scope strictly
                // to the keys of the plans they came from — a stall on
                // one plan's path must not inflate unrelated sibling
                // keys in a merged admission set.
                let mut matched_by_key: HashMap<&str, usize> = HashMap::new();
                for plan in plans {
                    let outcome = stalled.trie.check(&plan.prefix, &plan.parts, plan.rooted);
                    if let Some(blame) = outcome.blame {
                        return Err(format!(
                            "volume validation stalled for prefix '{blame}'; refusing to launch"
                        ));
                    }
                    if outcome.matched_stalled > 0 {
                        for key in plan.domains.iter().chain(plan.parent_mounts.iter()) {
                            let slot = matched_by_key.entry(key.as_str()).or_default();
                            *slot = (*slot).max(outcome.matched_stalled);
                        }
                    }
                }
                let matched_for = |key: &str| matched_by_key.get(key).copied().unwrap_or(0);
                // Failed-mount quarantine applies strictly to plan
                // domains — never to traversed parents.
                if let Some(dead) = domains_union.iter().find(|d| {
                    stalled.domains.get(d.as_str()).copied().unwrap_or(0) >= MAX_STALLED_PER_KEY
                }) {
                    return Err(format!(
                        "volume validation stalled for prefix '{dead}'; refusing to launch"
                    ));
                }
                let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
                // Total ceiling: live stalls (failed mount or
                // matched path, whichever binds) consume active
                // headroom on both domains and traversed parents,
                // so at most 2 workers (stalled + active) ever hold
                // permits for one path.
                let dom_ready = domains_union.iter().all(|d| {
                    Self::live_occupancy(&active, &stalled.domains, matched_for(d), d)
                        < MAX_STALLED_PER_KEY
                });
                let parents_ready = parents_union.iter().all(|p| {
                    Self::live_occupancy(&active, &stalled.domains, matched_for(p), p)
                        < MAX_STALLED_PER_KEY
                });
                if dom_ready && parents_ready {
                    for domain in domains_union.iter().chain(parents_union.iter()) {
                        *active.entry((*domain).clone()).or_default() += 1;
                    }
                    let owned: Vec<String> = domains_union
                        .iter()
                        .chain(parents_union.iter())
                        .map(|d| (*d).clone())
                        .collect();
                    return Ok(std::sync::Arc::new(CallGuard {
                        tracker: std::sync::Arc::clone(self),
                        books: std::sync::Mutex::new(CallBooks {
                            mode: BooksMode::Active(owned),
                            candidate: deepest.candidate.clone(),
                            hung_prefix: None,
                            mounts: std::sync::Arc::clone(&deepest.mounts),
                            deferred_target: None,
                        }),
                    }));
                }
            }
            if tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), notified)
                .await
                .is_err()
            {
                return Err(format!(
                    "volume validation timed out waiting for prefix '{}'; refusing to launch",
                    domains_union
                        .iter()
                        .chain(parents_union.iter())
                        .map(|d| d.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
    }
}

/// Folded path prefix kind plus its raw components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum KeyPrefix {
    /// Drive letter (`c:`), first component follows.
    Drive(char),
    /// UNC server/share pair follows.
    Unc,
    /// Single leading `/`.
    Root,
    /// Relative path (no prefix).
    Relative,
}

/// Split a source into its prefix kind plus raw components (empty
/// and `.` segments dropped, `..` kept for the caller to resolve or
/// skip) on the current host's rules.
/// Lowercase hex digits for the lossless-escape codec below.
const HEXDIGITS_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Lossless byte-string decode shared by path keys and mountinfo
/// mountpoints: valid UTF-8 passes through byte-identical, each
/// invalid byte `b` escapes as U+FFFD + `{b:02x}` hex, and literal
/// U+FFFD escapes as U+FFFD + `_` — injective, printable, NUL-free.
#[cfg_attr(windows, allow(dead_code))]
fn decode_bytes_losslessly(raw: &[u8]) -> String {
    let mut out = String::new();
    for chunk in raw.utf8_chunks() {
        out.push_str(&chunk.valid().replace('\u{FFFD}', "\u{FFFD}_"));
        for &b in chunk.invalid() {
            out.push('\u{FFFD}');
            out.push(HEXDIGITS_LOWER[(b >> 4) as usize] as char);
            out.push(HEXDIGITS_LOWER[(b & 0xF) as usize] as char);
        }
    }
    out
}

/// Unix path decode: [`decode_bytes_losslessly`] over the raw OS
/// bytes (existing keys unchanged — valid UTF-8 passes through
/// byte-identical, and escapes never introduce separators, so
/// downstream splitting is exact).
#[cfg(unix)]
fn decode_path_losslessly(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    decode_bytes_losslessly(path.as_os_str().as_bytes())
}

/// Windows analogue over WTF-16 units: lone surrogates escape as
/// `\u{FFFD}{s:04x}` (per-host injectivity is what matters — Unix
/// and Windows never share a keyspace).
#[cfg(windows)]
fn decode_path_losslessly(path: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;
    let mut out = String::new();
    for unit in char::decode_utf16(path.as_os_str().encode_wide()) {
        match unit {
            Ok('\u{FFFD}') => out.push_str("\u{FFFD}_"),
            Ok(c) => out.push(c),
            Err(e) => {
                out.push('\u{FFFD}');
                let s = e.unpaired_surrogate();
                for shift in [12, 8, 4, 0] {
                    out.push(HEXDIGITS_LOWER[((s >> shift) & 0xF) as usize] as char);
                }
            }
        }
    }
    out
}

/// Whether the host filesystem compares names case-insensitively:
/// always on Windows, never on Linux, and on macOS determined once
/// from the root filesystem (never touching possibly-hung remote
/// mounts). Unknown/error fails toward case-sensitive (status quo).
fn host_case_insensitive() -> bool {
    #[cfg(windows)]
    {
        true
    }
    #[cfg(target_os = "macos")]
    {
        static ROOT_CASE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ROOT_CASE.get_or_init(|| {
            // SAFETY: `pathconf` only reads filesystem attributes;
            // `"/"` is a valid static C string.
            unsafe { libc::pathconf(c"/".as_ptr(), libc::_PC_CASE_SENSITIVE) == 0 }
        })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        false
    }
}

fn split_key_parts(source: &Path) -> (KeyPrefix, Vec<String>) {
    split_key_parts_with(
        source,
        cfg!(windows),
        host_case_insensitive(),
        cfg!(target_os = "macos"),
    )
}

/// Non-contextual Unicode case equivalence for admission keys:
/// per-character lowercase, plus the mappings `lowercase` misses
/// but case-insensitive filesystems honor — final sigma `ς` → `σ`
/// (so Σ, σ, ς coalesce), micro sign `µ` → `μ`, long s `ſ` → `s`.
/// When `win32_ntfs` holds (Windows host rules, drive paths, UNC
/// paths), NTFS `$UpCase` equivalences apply too: dotless `ı` →
/// `i`, plus the simple-uppercase pairs `to_lowercase` misses
/// (`ϐ` → `β`, `ϵ` → `ε`, `ϑ` → `θ`, `ϰ` → `κ`, `ϖ` → `π`, `ϱ` →
/// `ρ`, `ϕ` → `φ`, `ẛ` → `ṡ`, `ͅ`/`ι` → `ι`, Cyrillic `ᲀ`–`ᲈ` →
/// their lowercase). APFS (macOS POSIX paths) keeps `ı` distinct
/// from `i`, so non-Win32 rules never apply the NTFS pairs.
/// Deliberately untouched everywhere: `ß` (never expands to `ss`
/// on the lowercase path — NTFS agrees).
fn fold_key_case(text: &str, win32_ntfs: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        for d in c.to_lowercase() {
            out.push(match d {
                '\u{3c2}' => '\u{3c3}',
                '\u{b5}' => '\u{3bc}',
                '\u{17f}' => 's',
                '\u{131}' if win32_ntfs => 'i',
                '\u{3d0}' if win32_ntfs => '\u{3b2}',
                '\u{3f5}' if win32_ntfs => '\u{3b5}',
                '\u{3d1}' if win32_ntfs => '\u{3b8}',
                '\u{3f0}' if win32_ntfs => '\u{3ba}',
                '\u{3d6}' if win32_ntfs => '\u{3c0}',
                '\u{3f1}' if win32_ntfs => '\u{3c1}',
                '\u{3d5}' if win32_ntfs => '\u{3c6}',
                '\u{1e9b}' if win32_ntfs => '\u{1e61}',
                '\u{345}' | '\u{1fbe}' if win32_ntfs => '\u{3b9}',
                '\u{1c80}' if win32_ntfs => '\u{432}',
                '\u{1c81}' if win32_ntfs => '\u{434}',
                '\u{1c82}' if win32_ntfs => '\u{43e}',
                '\u{1c83}' if win32_ntfs => '\u{441}',
                '\u{1c84}' if win32_ntfs => '\u{442}',
                '\u{1c85}' if win32_ntfs => '\u{442}',
                '\u{1c86}' if win32_ntfs => '\u{44a}',
                '\u{1c87}' if win32_ntfs => '\u{463}',
                '\u{1c88}' if win32_ntfs => '\u{a64b}',
                _ => d,
            });
        }
    }
    out
}

/// Canonical normalization for one key segment: NFD first when
/// `canon_unicode` holds (macOS APFS equates NFC/NFD spellings),
/// then case folding when `fold` holds, then NFD again (fold
/// outputs re-normalize so combining marks order canonically).
fn canon_fold_segment(text: &str, fold: bool, canon_unicode: bool, win32_ntfs: bool) -> String {
    let normalized;
    let text = if canon_unicode {
        normalized = nfd::nfd_normalize(text);
        normalized.as_str()
    } else {
        text
    };
    let folded;
    let text = if fold {
        folded = fold_key_case(text, win32_ntfs);
        folded.as_str()
    } else {
        text
    };
    if canon_unicode {
        nfd::nfd_normalize(text)
    } else {
        text.to_string()
    }
}

/// Strip a verbatim local-drive prefix (`\\?\<alpha>:` or
/// `//?/<alpha>:` + separator-or-end, mirroring
/// `match_sensitive_root`), returning the remainder for drive
/// parsing. Non-drive verbatim (UNC/device namespaces) is left
/// intact for the UNC branch + upstream refusal.
fn strip_verbatim_drive(text: &str) -> Option<&str> {
    let rest = text
        .strip_prefix(r"\\?\")
        .or_else(|| text.strip_prefix("//?/"))?;
    let bytes = rest.as_bytes();
    if rest.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (rest.len() == 2 || bytes[2] == b'/' || bytes[2] == b'\\')
    {
        Some(rest)
    } else {
        None
    }
}

/// Split with explicit host rules. Pure string surgery. Backslashes
/// normalize when `backslash_sep` holds or the spelling is
/// explicitly Windows-syntax (local drive, backslash UNC,
/// verbatim); otherwise Unix POSIX/relative paths split strictly
/// on `/` and keep `\` verbatim inside component names (matching
/// `Path::components`, where `..\..` is one filename — it must
/// never collapse into climbs that quarantine `/`). Case folds when
/// `case_insensitive` holds, or on drive/UNC spellings (whose
/// semantics travel with the spelling on any host); otherwise
/// root/relative paths keep exact segment case, so distinct
/// `/mnt/Data/x` and `/mnt/data/x` never conflate.
fn split_key_parts_with(
    source: &Path,
    backslash_sep: bool,
    case_insensitive: bool,
    canon_unicode: bool,
) -> (KeyPrefix, Vec<String>) {
    split_key_parts_str(
        &decode_path_losslessly(source),
        backslash_sep,
        case_insensitive,
        canon_unicode,
    )
}

/// [`split_key_parts_with`] over an already-decoded spelling: the
/// input MUST be [`decode_path_losslessly`] output (or derived from
/// it without loss, e.g. separator-swapped) — never
/// `.to_string_lossy()`, which would collapse distinct lone
/// surrogates onto U+FFFD before splitting.
/// Win32 trailing-dot/space trimming for one non-`..` key
/// component: NTFS ignores trailing ASCII spaces and periods on
/// non-verbatim paths, so `offline.` keys as `offline`. A segment
/// that would trim to empty (`...`, `"   "`) is retained untouched
/// so it never vanishes silently; leading dots (`.git`) are never
/// touched.
fn trim_win32_trailing(component: &str) -> &str {
    if component == ".." {
        return component;
    }
    let trimmed = component.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        component
    } else {
        trimmed
    }
}

fn split_key_parts_str(
    spelling: &str,
    backslash_sep: bool,
    case_insensitive: bool,
    canon_unicode: bool,
) -> (KeyPrefix, Vec<String>) {
    // Verbatim detection BEFORE unwrapping: verbatim paths keep
    // trailing dots/spaces significant (never trimmed below).
    let is_verbatim = spelling.starts_with(r"\\?\") || spelling.starts_with("//?/");
    // Verbatim local drives unwrap first so they key exactly like
    // the bare drive spelling — never as UNC `//?/...`.
    let unfolded: &str = match strip_verbatim_drive(spelling) {
        Some(unwrapped) => unwrapped,
        None => spelling,
    };
    let bytes = unfolded.as_bytes();
    // Explicitly Windows-syntax spellings on any host: local
    // drive `X:` or backslash UNC/verbatim `\\...`.
    let windows_syntax = (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || unfolded.starts_with(r"\\");
    let converted;
    let raw: &str = if backslash_sep || windows_syntax {
        converted = unfolded.replace('\\', "/");
        &converted
    } else {
        unfolded
    };
    // Prefix kind first, on the unfolded spelling (drive-letter
    // detection is case-agnostic on its face).
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        // Full Unicode fold: the ASCII gate above makes the drive
        // byte itself fold-identical either way.
        let drive = (bytes[0] as char)
            .to_lowercase()
            .next()
            .unwrap_or(bytes[0] as char);
        let win32_trim = !is_verbatim;
        let parts = canon_fold_segment(&raw[2..], true, canon_unicode, true)
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .map(|p| {
                if win32_trim {
                    trim_win32_trailing(p).to_string()
                } else {
                    p.to_string()
                }
            })
            .collect();
        return (KeyPrefix::Drive(drive), parts);
    }
    // Triple-slash Unix spellings are Root (`Path::components`
    // probes `/mnt/dead` for `///mnt/dead/x`), never UNC — check
    // before the two-slash UNC branch. Unc is only for genuine
    // `//server/share` spellings.
    let (prefix, rest) = if raw.starts_with("///") {
        (KeyPrefix::Root, raw.trim_start_matches('/'))
    } else if let Some(rest) = raw.strip_prefix("//") {
        (KeyPrefix::Unc, rest)
    } else if let Some(rest) = raw.strip_prefix('/') {
        (KeyPrefix::Root, rest)
    } else {
        (KeyPrefix::Relative, raw)
    };
    let fold = case_insensitive || matches!(prefix, KeyPrefix::Unc);
    let win32_ntfs = backslash_sep || windows_syntax || matches!(prefix, KeyPrefix::Unc);
    let folded;
    let rest = if fold || canon_unicode {
        // Full Unicode fold (Kelvin K, dotted capitals, sigmas,
        // and friends coalesce exactly as the filesystem compares),
        // plus NFD where the host equates canonically equivalent
        // spellings. Neither active: borrow the input untouched.
        folded = canon_fold_segment(rest, fold, canon_unicode, win32_ntfs);
        folded.as_str()
    } else {
        rest
    };
    let win32_trim = !is_verbatim && win32_ntfs;
    let parts = rest
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .map(|p| {
            if win32_trim {
                trim_win32_trailing(p).to_string()
            } else {
                p.to_string()
            }
        })
        .collect();
    (prefix, parts)
}

/// Bare floor spelling per prefix kind, used only when no takable
/// component exists at all.
fn prefix_floor(prefix: &KeyPrefix) -> String {
    match prefix {
        KeyPrefix::Drive(drive) => format!("{drive}:"),
        KeyPrefix::Unc => "//".to_string(),
        KeyPrefix::Root => "/".to_string(),
        KeyPrefix::Relative => String::new(),
    }
}

/// Anchor a relative source at the process cwd so admission plans
/// and traced attribution match identically under the same root
/// same root (relative retries otherwise key off thin air and
/// dodge path stall caps). Mirrors the traced walk's anchoring.
fn anchor_source(source: &Path) -> PathBuf {
    if !source.is_relative() {
        return source.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| anchor_source_with_cwd(source, &cwd))
        .unwrap_or_else(|_| source.to_path_buf())
}

/// Pure core of [`anchor_source`] (explicit cwd for hermetic tests).
fn anchor_source_with_cwd(source: &Path, cwd: &Path) -> PathBuf {
    if source.is_relative() {
        cwd.join(source)
    } else {
        source.to_path_buf()
    }
}

/// Collapse `..` over raw components without touching the
/// filesystem. Rooted paths clamp climbs at the root (OS semantics:
/// `/..` is `/`); relative paths preserve leading `..` so
/// `a/../../b` and `../b` — same destination — key alike.
fn resolve_key_components(parts: &[String], rooted: bool) -> Vec<String> {
    let mut stack: Vec<String> = Vec::new();
    let mut leading_parents = 0usize;
    for part in parts {
        if part == ".." {
            if stack.pop().is_none() && !rooted {
                leading_parents += 1;
            }
        } else {
            stack.push(part.clone());
        }
    }
    let mut out = vec!["..".to_string(); leading_parents];
    out.extend(stack);
    out
}

/// One exact resolved path for stalled-trie attribution: prefix
/// kind plus resolved components (folded lowercase by
/// [`split_key_parts`], so spellings of one path blame alike).
#[derive(Debug, Clone, PartialEq, Eq)]
struct StalledPath {
    prefix: KeyPrefix,
    components: Vec<String>,
}

impl StalledPath {
    fn of(source: &Path) -> Self {
        let (prefix, parts) = split_key_parts(source);
        let rooted = !matches!(prefix, KeyPrefix::Relative);
        let components = resolve_key_components(&parts, rooted);
        Self { prefix, components }
    }
}

/// Render for blame messages (`/mnt/dead`, `c:/users`,
/// `//srv/share`, `../b`).
fn format_stalled_path(prefix: &KeyPrefix, components: &[impl AsRef<str>]) -> String {
    let joined = components
        .iter()
        .map(|c| c.as_ref())
        .collect::<Vec<_>>()
        .join("/");
    match prefix {
        KeyPrefix::Drive(drive) => format!("{drive}:/{joined}"),
        KeyPrefix::Unc => format!("//{joined}"),
        KeyPrefix::Root => format!("/{joined}"),
        KeyPrefix::Relative => joined,
    }
}

/// One node of the stalled-prefix trie. Children keyed by owned
/// segment but queried by `&str`, so admission checks allocate
/// nothing per segment.
#[derive(Debug, Default)]
struct StalledTrieNode {
    stalled: usize,
    children: std::collections::HashMap<String, StalledTrieNode>,
}

/// Stalled-prefix trie: one root per prefix kind, then one level
/// per resolved component. A stall at `/mnt/dead` blocks retries
/// of `/mnt/dead/x` (prefix hit) but never `/mnt/cache` (sibling
/// miss) — exact paths, no top-1 quarantine.
#[derive(Debug, Default)]
struct StalledTrie {
    roots: std::collections::HashMap<KeyPrefix, StalledTrieNode>,
}

/// Outcome of one admission walk: fast-refusal blame plus the
/// maximum `stalled` count on matched trie ancestors/leaf, so
/// admission can cap `active + stalled` workers per path even
/// below the fast-refusal threshold.
#[derive(Debug)]
struct TrieCheck {
    blame: Option<String>,
    matched_stalled: usize,
}

impl StalledTrie {
    /// Check every traversed prefix of raw `parts` in one O(N)
    /// cursor walk (`..` pops the cursor stack, rooted climbs
    /// clamp): blame names the first prefix with `stalled >=
    /// MAX_STALLED_PER_KEY`, and `matched_stalled` carries the max
    /// on every matched node for the combined ceiling. Both
    /// scratch stacks are pre-sized — zero heap allocations per
    /// segment on the clean path (blame formats only on a hit).
    fn check(&self, prefix: &KeyPrefix, parts: &[String], rooted: bool) -> TrieCheck {
        let clean = TrieCheck {
            blame: None,
            matched_stalled: 0,
        };
        let base = match self.roots.get(prefix) {
            Some(base) => base,
            None => return clean,
        };
        let mut matched_stalled = base.stalled;
        if base.stalled >= MAX_STALLED_PER_KEY {
            return TrieCheck {
                blame: Some(format_stalled_path(prefix, &[] as &[String])),
                matched_stalled,
            };
        }
        let mut stack: Vec<&str> = Vec::new();
        let mut cursors: Vec<Option<&StalledTrieNode>> = Vec::new();
        stack.reserve(parts.len());
        cursors.reserve(parts.len());
        for part in parts {
            if part == ".." {
                let pop_component = matches!(stack.last(), Some(top) if *top != "..");
                if pop_component {
                    stack.pop();
                    cursors.pop();
                    continue;
                }
                if rooted {
                    continue;
                }
            }
            // Empty stack restarts at the prefix root; a
            // present-but-`None` cursor is off-trie and stays
            // off-trie until `..` pops back onto a matched
            // ancestor — never silently reset to root mid-path.
            let parent = match cursors.last() {
                None => Some(base),
                Some(node) => *node,
            };
            let child = parent.and_then(|n| n.children.get(part.as_str()));
            if let Some(node) = child {
                matched_stalled = matched_stalled.max(node.stalled);
                if node.stalled >= MAX_STALLED_PER_KEY {
                    let mut blamed: Vec<&str> = stack.clone();
                    blamed.push(part.as_str());
                    return TrieCheck {
                        blame: Some(format_stalled_path(prefix, &blamed)),
                        matched_stalled,
                    };
                }
            }
            stack.push(part.as_str());
            cursors.push(child);
        }
        TrieCheck {
            blame: None,
            matched_stalled,
        }
    }

    /// Record one stall at an exact resolved path (bare paths count
    /// on their prefix root).
    fn insert(&mut self, path: &StalledPath) {
        let mut node = self.roots.entry(path.prefix).or_default();
        for comp in &path.components {
            node = node.children.entry(comp.clone()).or_default();
        }
        node.stalled += 1;
    }

    /// Walk to the node at `comps` below `node`, if the whole
    /// chain exists.
    fn descend<'a>(
        mut node: &'a mut StalledTrieNode,
        comps: &[String],
    ) -> Option<&'a mut StalledTrieNode> {
        for comp in comps {
            node = node.children.get_mut(comp)?;
        }
        Some(node)
    }

    /// Drain one stall, pruning nodes left childless and unblamed
    /// (missing entries are a nop — release races absorption).
    fn remove(&mut self, path: &StalledPath) {
        {
            let root = match self.roots.get_mut(&path.prefix) {
                Some(root) => root,
                None => return,
            };
            let leaf = match Self::descend(root, &path.components) {
                Some(leaf) => leaf,
                None => return,
            };
            leaf.stalled = leaf.stalled.saturating_sub(1);
        }
        for depth in (0..path.components.len()).rev() {
            let root = match self.roots.get_mut(&path.prefix) {
                Some(root) => root,
                None => break,
            };
            let parent = match Self::descend(root, &path.components[..depth]) {
                Some(parent) => parent,
                None => break,
            };
            let prunable = parent
                .children
                .get(&path.components[depth])
                .is_some_and(|child| child.stalled == 0 && child.children.is_empty());
            if prunable {
                parent.children.remove(&path.components[depth]);
            } else {
                break;
            }
        }
        if self
            .roots
            .get(&path.prefix)
            .is_some_and(|node| node.stalled == 0 && node.children.is_empty())
        {
            self.roots.remove(&path.prefix);
        }
    }
}

/// One live mount: mountpoint + fstype, from
/// `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SystemMount {
    mountpoint: String,
    fstype: String,
}

/// Unescape one mountinfo field at the byte level (`\040` →
/// space, `\011` → tab, `\012` → newline, `\134` → backslash);
/// malformed escapes pass through literally. Byte-based so raw
/// non-UTF-8 mountpoints survive (mountinfo escapes are ASCII, so
/// this matches the old char-based behavior on valid input).
// Production-unused off Linux by design (table reads are
// Linux-gated); unit tests still exercise the parser everywhere.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unescape_mountinfo_bytes(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] != b'\\' {
            out.push(field[i]);
            i += 1;
            continue;
        }
        let code = &field[i + 1..field.len().min(i + 4)];
        match code {
            b"040" => out.push(b' '),
            b"011" => out.push(b'\t'),
            b"012" => out.push(b'\n'),
            b"134" => out.push(b'\\'),
            _ => {
                out.push(b'\\');
                out.extend_from_slice(code);
            }
        }
        i += 1 + code.len();
    }
    out
}

/// Parse `/proc/self/mountinfo` text into (mountpoint, fstype)
/// pairs. Pure and table-tested; malformed lines are skipped.
/// Field 5 is the mountpoint (never a literal space — always
/// octal-escaped); the fstype follows the standalone `-` field.
// Test/compat delegate (production reads raw bytes via
// `parse_mountinfo_bytes`); unit tests exercise it everywhere.
#[cfg_attr(not(test), allow(dead_code))]
fn parse_mountinfo(text: &str) -> Vec<SystemMount> {
    parse_mountinfo_bytes(text.as_bytes())
}

/// Byte-core mountinfo parser: works on raw procfs bytes so one
/// non-UTF-8 mountpoint never drops the whole table. Every
/// unescaped mountpoint decodes via [`decode_bytes_losslessly`],
/// exactly matching admission-plan and breadcrumb key encoding
/// (literal U+FFFD escapes identically on both sides).
// Production-unused off Linux by design (table reads are
// Linux-gated); unit tests still exercise the parser everywhere.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_mountinfo_bytes(data: &[u8]) -> Vec<SystemMount> {
    let mut mounts = Vec::new();
    for line in data.split(|b| *b == b'\n') {
        let fields: Vec<&[u8]> = line
            .split(|b: &u8| b.is_ascii_whitespace())
            .filter(|f| !f.is_empty())
            .collect();
        if fields.len() < 10 {
            continue;
        }
        let dash = fields[6..].iter().position(|f| *f == b"-");
        let Some(offset) = dash else { continue };
        let fstype = match fields.get(6 + offset + 1) {
            Some(fstype) => String::from_utf8_lossy(fstype).into_owned(),
            None => continue,
        };
        mounts.push(SystemMount {
            mountpoint: decode_bytes_losslessly(&unescape_mountinfo_bytes(fields[4])),
            fstype,
        });
    }
    mounts
}

/// Virtual fstypes share the kernel's fate, never a disk's: they
/// never name a fault domain. `autofs` dispatchers count too: each
/// automount key resolves independently, so sibling keys must
/// never share a quarantine.
fn is_virtual_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "tmpfs" | "devtmpfs" | "proc" | "sysfs" | "cgroup2" | "autofs"
    )
}

/// Anchor mountpoints that never name a fault domain (`/` would
/// match everything; the rest are virtual). `/tmp` is NOT skipped:
/// `tmpfs /tmp` still isolates per directory via the virtual
/// boundary rule, while a real disk/NFS `/tmp` shares one mount
/// domain cap across siblings.
fn is_skipped_mountpoint(mountpoint: &str) -> bool {
    matches!(mountpoint, "/" | "/proc" | "/sys" | "/dev")
}

/// Live mount table on Linux (`/proc/self/mountinfo` — a pure
/// in-kernel procfs read, zero NFS RPCs). Empty when unreadable
/// (bare containers) and unattempted off Linux (macOS, Windows):
/// callers fall back to depth-2 segments.
fn read_mount_table() -> Vec<SystemMount> {
    // Linux only: on Windows a rooted `/proc/...` read resolves
    // against the current drive and can dial/block on an
    // unresponsive share — zero filesystem I/O off Linux.
    #[cfg(target_os = "linux")]
    {
        std::fs::read("/proc/self/mountinfo")
            .map(|data| parse_mountinfo_bytes(&data))
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Fallback fault domain from a resolved stack: depth-2 segments
/// (`/mnt/dead`, `c:/users`, `//srv/share`), depth-1 only when a
/// single component exists. The shared bare parent is never
/// emitted while a deeper unit exists.
fn fallback_domain(prefix: &KeyPrefix, stack: &[&str]) -> String {
    let mut comps = stack.iter();
    let first = comps.next().copied().unwrap_or_default();
    let second = comps.next().copied();
    match prefix {
        KeyPrefix::Drive(drive) => format!("{drive}:/{first}"),
        KeyPrefix::Unc => match second {
            Some(share) => format!("//{first}/{share}"),
            None => format!("//{first}"),
        },
        KeyPrefix::Root => match second {
            Some(next) => format!("/{first}/{next}"),
            None => format!("/{first}"),
        },
        KeyPrefix::Relative => match second {
            Some(next) => format!("{first}/{next}"),
            None => first.to_string(),
        },
    }
}

/// Deepest mountpoint prefixing `path`, skipping only anchor
/// mountpoints (`/`, `/proc`, `/sys`, `/dev`) — virtual
/// fstypes still match, so callers can scope *inside* a virtual
/// boundary instead of inheriting the enclosing disk mount.
fn longest_matching_mount<'m>(path: &str, mounts: &'m [SystemMount]) -> Option<&'m SystemMount> {
    let mut best: Option<&SystemMount> = None;
    for mount in mounts {
        if is_skipped_mountpoint(&mount.mountpoint) {
            continue;
        }
        let mp = mount.mountpoint.as_str();
        let matches =
            path.len() > mp.len() && path.starts_with(mp) && path.as_bytes()[mp.len()] == b'/'
                || path == mp;
        // Equal-length ties select the latest entry: stacked mounts
        // list the topmost/visible mount last, so an `autofs`
        // trigger must never shadow its covering filesystem.
        if matches && best.is_none_or(|b: &SystemMount| mp.len() >= b.mountpoint.len()) {
            best = Some(mount);
        }
    }
    best
}

/// Fault domain for one resolved stack on Linux Root paths: the
/// longest matching mountpoint, except a virtual winner scopes
/// the domain inside/below the virtual boundary (one component
/// past it, so nested virtual mounts never inherit an enclosing
/// disk quarantine); depth-1 virtual mounts fall back exactly.
/// Other prefixes use the depth-2 fallback. `None` for an empty
/// stack (bare floors emit nothing while deeper domains exist).
fn domain_for_stack(prefix: &KeyPrefix, stack: &[&str], mounts: &[SystemMount]) -> Option<String> {
    if stack.is_empty() {
        return None;
    }
    if matches!(prefix, KeyPrefix::Root) {
        let path = format!("/{}", stack.join("/"));
        if let Some(winner) = longest_matching_mount(&path, mounts) {
            if !is_virtual_fstype(&winner.fstype) {
                return Some(winner.mountpoint.clone());
            }
            let mp_depth = winner
                .mountpoint
                .split('/')
                .filter(|s| !s.is_empty())
                .count();
            if mp_depth >= 2 {
                let end = (mp_depth + 1).min(stack.len());
                return Some(format!("/{}", stack[..end].join("/")));
            }
            return Some(fallback_domain(prefix, stack));
        }
    }
    Some(fallback_domain(prefix, stack))
}

/// Independent mount fault domains for one source, emitted at
/// `..` turning points (descent peaks — a `..` that pops right
/// after a descent) and at path end, in a single O(N) pass.
/// Consecutive climbs emit nothing further, so `/mnt` never
/// appears while `/mnt/dead` exists; bare floors emit nothing
/// while deeper domains exist (floor only when the whole path
/// stays there). Returns `(domains, parent_mounts)`: on Root
/// paths, `parent_mounts` additionally collects every distinct
/// non-skipped, non-virtual mountpoint the descended prefixes
/// traverse that is not already a domain — the parent metadata
/// the walk probes before reaching the child mount.
fn emit_active_domains(
    prefix: &KeyPrefix,
    parts: &[String],
    mounts: &[SystemMount],
) -> (Vec<String>, Vec<String>) {
    use std::collections::BTreeSet;
    let rooted = !matches!(prefix, KeyPrefix::Relative);
    let mut domains = BTreeSet::new();
    let mut parents = BTreeSet::new();
    let mut stack: Vec<&str> = Vec::new();
    // Incrementally maintained "/a/b/..." rendering of `stack`
    // (with truncation points), so parent matching stays O(N)
    // total instead of rejoining per descent.
    let mut descended = String::new();
    let mut lens: Vec<usize> = Vec::new();
    let mut prev_was_descent = false;
    for part in parts {
        if part == ".." {
            let pop_component = matches!(stack.last(), Some(top) if *top != "..");
            if pop_component {
                if prev_was_descent {
                    if let Some(domain) = domain_for_stack(prefix, &stack, mounts) {
                        domains.insert(domain);
                    }
                }
                stack.pop();
                if let Some(len) = lens.pop() {
                    descended.truncate(len);
                }
            } else if !rooted {
                stack.push("..");
            }
            prev_was_descent = false;
        } else {
            stack.push(part.as_str());
            if matches!(prefix, KeyPrefix::Root) {
                lens.push(descended.len());
                descended.push('/');
                descended.push_str(part.as_str());
                if let Some(hit) = longest_matching_mount(&descended, mounts) {
                    if !is_virtual_fstype(&hit.fstype) {
                        parents.insert(hit.mountpoint.clone());
                    }
                }
            }
            prev_was_descent = true;
        }
    }
    if let Some(domain) = domain_for_stack(prefix, &stack, mounts) {
        domains.insert(domain);
    }
    if domains.is_empty() {
        domains.insert(prefix_floor(prefix));
    }
    let domains: Vec<String> = domains.into_iter().collect();
    let parent_mounts: Vec<String> = parents
        .into_iter()
        .filter(|p| !domains.contains(p))
        .collect();
    (domains, parent_mounts)
}

/// One admission request: raw parts for the O(N) trie cursor
/// walk plus pre-derived fault domains (derived once, consulted
/// on every loop pass), traversed parent mounts (capacity-held
/// alongside domains so concurrent entries through shared parent
/// metadata stay bounded), the full resolved candidate (the
/// fail-closed blame when a hang reports nothing), and the mount
/// table snapshot the domains were derived from (shared into the
/// books so hang-domain resolution never re-reads `/proc`).
#[derive(Debug, Clone)]
struct AdmissionPlan {
    prefix: KeyPrefix,
    parts: Vec<String>,
    rooted: bool,
    domains: Vec<String>,
    parent_mounts: Vec<String>,
    candidate: StalledPath,
    mounts: std::sync::Arc<[SystemMount]>,
}

impl AdmissionPlan {
    /// Hermetic core over an already-anchored path: explicit mount
    /// table (no `/proc` read, no cwd join), so domain tests pin
    /// the fallback exactly on every host.
    #[cfg(test)]
    fn for_anchored(anchored: &Path, mounts: &[SystemMount]) -> Self {
        Self::for_anchored_with(
            anchored,
            std::sync::Arc::from(mounts),
            cfg!(windows),
            host_case_insensitive(),
            cfg!(target_os = "macos"),
        )
    }

    /// Hermetic core with explicit Win32 mode: when
    /// `win32_lex_first` holds and the path is non-verbatim, `.`
    /// and `..` collapse lexically first — matching the validating
    /// walk on Windows — so admission plans the probed
    /// destination, never the raw spelling. `case_insensitive`
    /// folds root-segment case per the host filesystem rule
    /// (production passes [`host_case_insensitive`]). Takes the
    /// mount table as a shared `Arc` (moved in, never reallocated);
    /// [`for_anchored`](Self::for_anchored) stays the thin
    /// slice-based wrapper for tests.
    fn for_anchored_with(
        anchored: &Path,
        mounts: std::sync::Arc<[SystemMount]>,
        win32_lex_first: bool,
        case_insensitive: bool,
        canon_unicode: bool,
    ) -> Self {
        // Decode once, losslessly, up front: every downstream
        // consumer works on this spelling, so distinct lone
        // surrogates never collapse before splitting. (The escape
        // codec emits the U+FFFD *character* plus hex — no
        // backslashes — so separator-swapping below only touches
        // genuine separators.)
        let decoded = decode_path_losslessly(anchored);
        let collapsed;
        let spelling = if win32_lex_first && !is_verbatim_windows(anchored) {
            // Separators first: identical structure on every host
            // (no-op on Windows, where both separate; required for
            // forced-mode collapse of backslash spellings).
            match lexical_normalize(Path::new(&decoded.replace('\\', "/"))) {
                Some(normalized) => {
                    collapsed = normalized.to_str().unwrap_or(&decoded).to_string();
                    collapsed.as_str()
                }
                None => decoded.as_str(),
            }
        } else {
            decoded.as_str()
        };
        let (prefix, parts) =
            split_key_parts_str(spelling, win32_lex_first, case_insensitive, canon_unicode);
        let rooted = !matches!(prefix, KeyPrefix::Relative);
        let (mut domains, mut parent_mounts) = emit_active_domains(&prefix, &parts, &mounts);
        domains.sort();
        domains.dedup();
        parent_mounts.sort();
        parent_mounts.dedup();
        let candidate = StalledPath {
            prefix,
            components: resolve_key_components(&parts, rooted),
        };
        Self {
            prefix,
            parts,
            rooted,
            domains,
            parent_mounts,
            candidate,
            mounts,
        }
    }
}

/// Run blocking validation `f` on a dedicated detached thread with
/// a hard timeout. Deliberately NOT `spawn_blocking`: a Tokio
/// timeout drops the `JoinHandle` but leaves the closure running in
/// the shared blocking pool, so sequential hung calls would starve
/// unrelated blocking I/O and hang `Runtime::drop`. A detached OS
/// thread never enters that pool and never blocks shutdown.
/// Saturation, timeout, and worker loss all fail closed.
///
/// Test-only seam: production routes through
/// [`run_keyed_validation_bounded`]; these unit tests pin the raw
/// spawn/timeout/shutdown contract directly.
#[cfg(test)]
async fn run_validation_bounded<F, T>(
    semaphore: &std::sync::Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
    f: F,
) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    match spawn_bounded(semaphore, timeout, f).await? {
        BoundedOutcome::Completed(result) => result,
        BoundedOutcome::WorkerDropped => {
            Err("volume validation failed: worker dropped".to_string())
        }
        BoundedOutcome::TimedOut => Err(format!(
            "volume validation timed out after {}s; refusing to launch",
            timeout.as_secs()
        )),
    }
}

/// Structural outcome of one bounded spawn: callers match on the
/// variant — never on message text — so timeout attribution
/// cannot silently detach from a reworded diagnostic.
enum BoundedOutcome<T> {
    Completed(Result<T, String>),
    TimedOut,
    WorkerDropped,
}

/// Handoff cell for off-executor results: the worker stores its
/// value (or drops it in-thread if already abandoned) and waits
/// until the executor claims it or abandons — so UNCLAIMED values
/// (timed out, abandoned, or post-store cancelled before the claim)
/// are NEVER dropped on the Tokio runtime thread, even when
/// produced before the timeout. Notably `EgressGuard`, whose drop
/// runs nft/WFP teardown, always resolves in-thread unless the
/// executor claimed it first — a claim transfers ownership (and
/// the eventual drop) to the caller.
struct Handoff<T> {
    value: Option<Result<T, String>>,
    abandoned: bool,
}

type SharedHandoff<T> = std::sync::Arc<(std::sync::Mutex<Handoff<T>>, std::sync::Condvar)>;

/// RAII abandonment shared by both spawn seams: on drop (timeout,
/// cancellation) marks the handoff abandoned and wakes the worker —
/// without touching or dropping the value itself. Disarm after a
/// clean claim.
struct AbandonOnDrop<T> {
    shared: Option<SharedHandoff<T>>,
}

impl<T> AbandonOnDrop<T> {
    fn disarm(mut self) {
        self.shared.take();
    }
}

impl<T> Drop for AbandonOnDrop<T> {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            let (lock, condvar) = &*shared;
            lock.lock().unwrap_or_else(|e| e.into_inner()).abandoned = true;
            condvar.notify_one();
        }
    }
}

/// Drive one handoff worker to completion under `deadline`: spawn,
/// await the unit readiness signal, then claim the value (waking
/// the worker to exit) or abandon on timeout. Cancellation-safe:
/// dropping the future abandons via [`AbandonOnDrop`], and the
/// worker always resolves unclaimed values in-thread. A
/// `Completed(result)` return transfers ownership to the caller —
/// only unclaimed results enjoy the off-executor drop guarantee.
async fn drive_handoff_worker<F, T>(
    permit: tokio::sync::OwnedSemaphorePermit,
    thread_name: &'static str,
    stage: &'static str,
    deadline: tokio::time::Instant,
    f: F,
) -> Result<BoundedOutcome<T>, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    let shared: SharedHandoff<T> = std::sync::Arc::new((
        std::sync::Mutex::new(Handoff {
            value: None,
            abandoned: false,
        }),
        std::sync::Condvar::new(),
    ));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let abandon = AbandonOnDrop {
        shared: Some(std::sync::Arc::clone(&shared)),
    };
    {
        let shared = std::sync::Arc::clone(&shared);
        std::thread::Builder::new()
            .name(thread_name.into())
            .spawn(move || {
                let _permit = permit;
                let mut result = Some(f());
                let (lock, condvar) = &*shared;
                {
                    let mut handoff = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if !handoff.abandoned {
                        handoff.value = result.take();
                    }
                }
                // Outside the mutex: teardown (guard/nft drops)
                // must never run under the handoff lock.
                drop(result);
                let _ = ready_tx.send(());
                let mut handoff = lock.lock().unwrap_or_else(|e| e.into_inner());
                while !(handoff.abandoned || handoff.value.is_none()) {
                    handoff = condvar.wait(handoff).unwrap_or_else(|e| e.into_inner());
                }
                // Post-store abandonment: reclaim the unclaimed value
                // HERE so the final `Arc` never hits zero on the
                // runtime thread — teardown runs in this worker with
                // `_permit` still held.
                let unclaimed = if handoff.abandoned {
                    handoff.value.take()
                } else {
                    None
                };
                drop(handoff);
                drop(unclaimed);
            })
            .map_err(|e| format!("{stage} failed to spawn: {e}"))?;
    }
    match tokio::time::timeout_at(deadline, ready_rx).await {
        Ok(Ok(())) => {
            let mut handoff = shared.0.lock().unwrap_or_else(|e| e.into_inner());
            match handoff.value.take() {
                Some(result) => {
                    drop(handoff);
                    shared.1.notify_one();
                    abandon.disarm();
                    Ok(BoundedOutcome::Completed(result))
                }
                // Defensive: readiness implies a stored value (the
                // worker stores-or-drops before signaling, and only
                // this path abandons — yet it hasn't). Fail closed.
                None => {
                    drop(handoff);
                    drop(abandon);
                    Ok(BoundedOutcome::WorkerDropped)
                }
            }
        }
        // Sender dropped: the worker died before storing (panic in
        // `f()`); nothing is stashed, so plain disarm suffices.
        Ok(Err(_)) => {
            abandon.disarm();
            Ok(BoundedOutcome::WorkerDropped)
        }
        Err(_) => {
            drop(abandon);
            Ok(BoundedOutcome::TimedOut)
        }
    }
}

/// Spawn `f` on a dedicated detached thread (never the Tokio
/// blocking pool) and await it with a hard timeout, reporting the
/// outcome structurally. Shared by the plain and keyed seams.
async fn spawn_bounded<F, T>(
    semaphore: &std::sync::Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
    f: F,
) -> Result<BoundedOutcome<T>, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    let permit = semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| "volume validation saturated; refusing to launch".to_string())?;
    let deadline = tokio::time::Instant::from_std(std::time::Instant::now() + timeout);
    drive_handoff_worker(
        permit,
        "runner-vol-validate",
        "volume validation",
        deadline,
        f,
    )
    .await
}

/// [`spawn_bounded`] for internal steps: the permit wait itself is
/// deadline-bounded instead of fail-fast, so healthy bursts queue
/// for milliseconds instead of refusing — while a hung subsystem
/// still resolves by the deadline. Total step time never exceeds
/// `timeout` (one deadline covers queueing plus work).
async fn spawn_bounded_waiting<F, T>(
    semaphore: &std::sync::Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
    stage: &'static str,
    f: F,
) -> Result<BoundedOutcome<T>, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    let deadline = tokio::time::Instant::from_std(std::time::Instant::now() + timeout);
    let permit = match tokio::time::timeout_at(deadline, semaphore.clone().acquire_owned()).await {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            return Err(format!("{stage} saturated; refusing to launch"));
        }
        Err(_) => return Ok(BoundedOutcome::TimedOut),
    };
    drive_handoff_worker(permit, "runner-bounded-worker", stage, deadline, f).await
}

/// Keyed admission around [`spawn_bounded`]: trie + domain
/// fault isolation runs BEFORE the global slot, so a stalled path
/// fails closed immediately without spawning threads or consuming
/// the shared pool — healthy distinct paths stay fully available
/// no matter how backed up one prefix gets. The closure receives
/// a [`Breadcrumb`] handle to record where it hangs; production
/// validators report their source through it.
async fn run_keyed_validation_bounded<F, T>(
    tracker: &std::sync::Arc<KeyTracker>,
    plan: &AdmissionPlan,
    semaphore: &std::sync::Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
    f: F,
) -> Result<T, String>
where
    // `Fn`, not `FnOnce`: a deferred pass re-invokes the closure
    // after merged re-admission.
    F: Fn(Breadcrumb) -> Result<T, String> + Send + Sync + 'static,
    T: Send + 'static,
{
    let deadline = std::time::Instant::now() + timeout;
    // Cumulative admission set: the initial plan, plus one merged
    // target plan per deferred pass. Re-admission pre-charges each
    // merged target, so the re-walk finds its domains held and
    // proceeds (at most two passes per target); the shared
    // deadline bounds the loop regardless.
    let mut plans = vec![plan.clone()];
    // Shared across passes AND detached stragglers: a timed-out
    // thread may still be inside `f` when the next pass spawns.
    let f = std::sync::Arc::new(f);
    loop {
        let guard = tracker.admit(&plans, deadline).await?;
        // Time spent waiting for admission counts against the total
        // budget: the spawn gets only what remains, and an exhausted
        // budget fails fast (releasing the admission) without spawning.
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            guard.release();
            return Err("volume validation budget exhausted; refusing to launch".to_string());
        }
        // Armed across the spawn await: dropping this future
        // mid-await (abort, cancellation) settles the books at once
        // instead of stranding `active` charges on unrelated domains
        // until the worker returns.
        let cancel = CancelToStalledOnDrop::armed(&guard);
        let outcome = match spawn_bounded(semaphore, remaining, {
            let guard = std::sync::Arc::clone(&guard);
            let f = std::sync::Arc::clone(&f);
            move || {
                let _release = ReleaseOnReturn {
                    guard: std::sync::Arc::clone(&guard),
                };
                let breadcrumb = Breadcrumb { guard };
                f(breadcrumb)
            }
        })
        .await
        {
            Ok(outcome) => outcome,
            // Spawn never happened (saturated pool, thread failure):
            // release the admission instead of leaking it.
            Err(e) => {
                cancel.disarm();
                guard.release();
                return Err(e);
            }
        };
        cancel.disarm();
        match outcome {
            BoundedOutcome::Completed(result) => {
                // Deferred target stashed mid-walk? Release the
                // spent guard (the exited worker's own release is
                // then a nop, in either order) and re-run merged
                // inside the remaining deadline.
                let deferred = guard
                    .books
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .deferred_target
                    .take();
                if let Some(target) = deferred {
                    guard.release();
                    plans.push(target);
                    continue;
                }
                return result;
            }
            BoundedOutcome::WorkerDropped => {
                return Err("volume validation failed: worker dropped".to_string());
            }
            BoundedOutcome::TimedOut => {
                guard.mark_timeout();
                return Err(format!(
                    "volume validation timed out after {}s; refusing to launch",
                    timeout.as_secs()
                ));
            }
        }
    }
}

/// Validate bind volumes off the executor, one volume per call:
/// each source admits only its own plan guard, so a hung volume
/// holds no other path hostage — completed healthy volumes drop
/// immediately, and never-reached ones stay untouched when an
/// earlier volume hangs or refuses. All volumes share one total
/// budget. The injected `validate_one` keeps the loop testable
/// with simulated stalls (production passes `with_mount_traced`
/// wired to the breadcrumb).
async fn validate_volumes_with<F>(
    tracker: &std::sync::Arc<KeyTracker>,
    semaphore: &std::sync::Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
    volumes: Vec<OciVolume>,
    validate_one: F,
) -> Result<Vec<OciMount>, String>
where
    F: Fn(&OciVolume, &Breadcrumb) -> Result<OciMount, String> + Clone + Send + Sync + 'static,
{
    let deadline = std::time::Instant::now() + timeout;
    let mut mounts = Vec::with_capacity(volumes.len());
    let mut plans: Option<Vec<AdmissionPlan>> = None;
    for (i, volume) in volumes.iter().enumerate() {
        // Zero-I/O gate first: hostile spellings (notably UNC)
        // refuse here, before admission, traced walks, thread
        // spawns, or anything that could dial.
        validate_user_volume_source_lexical(&volume.source)?;
        // Budget check immediately after the gate: an exhausted
        // budget fails fast without discovery, admission, or spawn.
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("volume validation budget exhausted; refusing to launch".to_string());
        }
        // OS plan discovery runs once, lazily, on a bounded
        // detached worker under the remaining launch budget — never
        // inline on the executor.
        if plans.is_none() {
            let owned = volumes.clone();
            plans = Some(
                discover_volume_plans_bounded(remaining, move || discover_volume_plans(&owned))
                    .await?,
            );
        }
        // Discovery consumed budget too: refresh before admission so
        // queueing/I/O never escapes the caller's single timeout.
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("volume validation budget exhausted; refusing to launch".to_string());
        }
        let plan = &plans.as_ref().expect("discovered above")[i];
        let validate_one = validate_one.clone();
        let volume = volume.clone();
        let mount =
            run_keyed_validation_bounded(tracker, plan, semaphore, remaining, move |breadcrumb| {
                validate_one(&volume, &breadcrumb)
            })
            .await?;
        mounts.push(mount);
    }
    Ok(mounts)
}

/// Blocking OS discovery for one validation batch: the mount
/// table (read once, shared by every volume) plus per-volume
/// anchoring into admission plans.
fn discover_volume_plans(volumes: &[OciVolume]) -> Vec<AdmissionPlan> {
    let mounts: std::sync::Arc<[SystemMount]> = read_mount_table().into();
    volumes
        .iter()
        .map(|volume| {
            AdmissionPlan::for_anchored_with(
                &anchor_source(&volume.source),
                std::sync::Arc::clone(&mounts),
                cfg!(windows),
                host_case_insensitive(),
                cfg!(target_os = "macos"),
            )
        })
        .collect()
}

/// [`discover_volume_plans`] off the async executor: table reads
/// and anchoring can block on unresponsive filesystems, so they
/// run on a bounded detached worker under the remaining launch
/// budget. Generic over the discovery closure for deterministic
/// tests (production passes [`discover_volume_plans`]).
async fn discover_volume_plans_bounded<F>(
    timeout: std::time::Duration,
    discover: F,
) -> Result<Vec<AdmissionPlan>, String>
where
    F: FnOnce() -> Vec<AdmissionPlan> + Send + 'static,
{
    match spawn_bounded_waiting(
        &DISCOVERY_SEMAPHORE,
        timeout,
        "volume validation discovery",
        || Ok(discover()),
    )
    .await?
    {
        BoundedOutcome::Completed(plans) => plans,
        BoundedOutcome::WorkerDropped => {
            Err("volume validation discovery worker dropped; refusing to launch".to_string())
        }
        BoundedOutcome::TimedOut => {
            Err("volume validation budget exhausted; refusing to launch".to_string())
        }
    }
}

/// Validate bind volumes off the executor: `with_mount_traced_gated`
/// runs per volume on a scratch spec (mount assembly is
/// command/env-independent), reporting each probed prefix and
/// traversed link to the validation breadcrumb and gating each
/// revealed symlink target through breadcrumb admission before
/// probing it; mounts merge in order.
async fn validate_volumes_bounded(volumes: Vec<OciVolume>) -> Result<Vec<OciMount>, String> {
    validate_volumes_with(
        &KEY_TRACKER,
        &VALIDATION_SEMAPHORE,
        VOLUME_VALIDATE_TIMEOUT,
        volumes,
        |volume, breadcrumb| {
            let mut spec = OciBundleSpec::new(Vec::new(), Vec::new()).with_mount_traced_gated(
                &volume.source,
                &volume.destination,
                volume.readonly,
                |step| breadcrumb.report_step(&step),
                |target| breadcrumb.enter_target(target),
            )?;
            spec.mounts
                .pop()
                .ok_or_else(|| "volume produced no mount".to_string())
        },
    )
    .await
}

/// Verified devices for one launch (CDI GPUs plus optional
/// KVM): OCI device entries, CDI bind mounts, audited CDI
/// hooks, and CDI env.
#[derive(Debug)]
struct LaunchDevices {
    devices: Vec<OciLinuxDevice>,
    mounts: Vec<OciMount>,
    hooks: Vec<OciHook>,
    env: Vec<String>,
}

/// Resolve + verify the launch's requested devices. Strict
/// refuses unverifiable GPU/KVM requests; non-strict warns and
/// returns what verified (possibly nothing — documented, never
/// silent). Pure I/O, no side effects: safe before any setup.
fn resolve_launch_devices(launch: &ContainerLaunch) -> Result<LaunchDevices, String> {
    let mut out = LaunchDevices {
        devices: Vec::new(),
        mounts: Vec::new(),
        hooks: Vec::new(),
        env: Vec::new(),
    };
    if !launch.gpus.is_empty() {
        let dirs = launch.cdi_dirs.clone().unwrap_or_else(|| {
            cdi::DEFAULT_CDI_DIRS
                .iter()
                .map(std::path::PathBuf::from)
                .collect()
        });
        let selected = cdi::discover_cdi_specs(&dirs)
            .and_then(|specs| cdi::select_requested(&specs, &launch.gpus));
        match selected {
            Ok(selection) => {
                // Preload hooks are a security boundary: refuse
                // in every mode, strict or not.
                cdi::reject_ld_preload_env(&selection.env)?;
                // Dynamic nodes re-verified at bundle
                // construction (vanish/renumber fail-closed in
                // strict mode, warn-and-drop otherwise).
                match cdi::refresh_cdi_devices(&selection.devices) {
                    Ok(fresh) => out.devices.extend(fresh),
                    Err(e) => {
                        if launch.strict_devices {
                            return Err(format!(
                                "strict device isolation: device refresh failed: {e}"
                            ));
                        }
                        eprintln!(
                            "runner: device refresh failed ({e}); proceeding unisolated (non-strict)"
                        );
                    }
                }
                out.mounts.extend(selection.mounts);
                out.hooks.extend(selection.hooks);
                out.env.extend(selection.env);
            }
            Err(e) => {
                if launch.strict_devices {
                    return Err(format!(
                        "strict device isolation: GPU verification failed: {e}"
                    ));
                }
                eprintln!(
                    "runner: GPU verification failed ({e}); proceeding unisolated (non-strict)"
                );
            }
        }
    }
    if launch.kvm {
        let verified = match launch.kvm_path.as_deref() {
            Some(path) => cdi::verify_kvm_node_at(path),
            None => cdi::verify_kvm_node(),
        };
        match verified {
            Ok(device) => out.devices.push(device),
            Err(e) => {
                if launch.strict_devices {
                    return Err(format!(
                        "strict device isolation: KVM verification failed: {e}"
                    ));
                }
                eprintln!(
                    "runner: KVM verification failed ({e}); proceeding unisolated (non-strict)"
                );
            }
        }
    }
    Ok(out)
}

/// Merge CDI env into the spec env exactly once: `KEY=value`
/// pairs keyed on the first `=` (malformed entries fail closed);
/// CDI values replace existing keys (device selection is
/// authoritative). Callers pass placement env via `launch.env`;
/// the sandbox never strips or re-derives it (no double filter).
fn merge_env_once(spec_env: &mut Vec<String>, cdi_env: Vec<String>) -> Result<(), String> {
    for entry in cdi_env {
        let Some((key, _)) = entry.split_once('=') else {
            return Err(format!("CDI env entry without '=': '{entry}'"));
        };
        match spec_env
            .iter()
            .position(|existing| existing.split_once('=').is_some_and(|(k, _)| k == key))
        {
            Some(at) => spec_env[at] = entry,
            None => spec_env.push(entry),
        }
    }
    Ok(())
}

/// Validate, probe, assemble, and spawn one container (shared by the
/// streaming and captured paths). Pure validations run before any
/// side effect; each fallible setup step tears down on failure.
async fn launch_container(
    bundle_parent: &Path,
    launch: &ContainerLaunch,
) -> Result<LaunchedContainer, String> {
    if launch.command.is_empty() {
        return Err("no command to execute".to_string());
    }
    if launch.image.trim().is_empty() {
        return Err(
            "container execution requires an image (--image or [sandbox.container] default_image)"
                .to_string(),
        );
    }
    // Pure validations before any side effect: volumes validate here
    // so a /home source fails closed with no bundle and no spawn.
    // Blocking filesystem validation (canonicalization can stall on
    // hard-mounted network paths) runs bounded off the executor.
    let env = launch.env.clone().unwrap_or_else(host_env);
    let mut spec = OciBundleSpec::new(launch.command.clone(), env)
        .with_pids_limit(DEFAULT_CONTAINER_PIDS_MAX)?;
    if !launch.volumes.is_empty() {
        let mounts = validate_volumes_bounded(launch.volumes.clone()).await?;
        spec.mounts.extend(mounts);
    }
    // Device isolation before any side effect: CDI GPUs and KVM
    // resolve + verify here so failures refuse with no bundle and
    // no spawn. Strict refuses unverifiable requests; non-strict
    // warns and proceeds unisolated (documented, never silent).
    let devices = resolve_launch_devices(launch)?;
    if !devices.devices.is_empty() {
        spec = spec.with_devices(&devices.devices, "rwm")?;
    }
    spec.mounts.extend(devices.mounts);
    // Audited CDI hooks (empty unless the selected specs carried
    // allowlisted `createContainer` hooks — see `with_hooks`).
    spec = spec.with_hooks(&devices.hooks)?;
    merge_env_once(&mut spec.process.env, devices.env)?;
    spec = spec.with_offline_network(launch.no_network);
    spec.annotations
        .insert("org.runner.image".to_string(), launch.image.clone());
    let runtime = probe_oci_runtime(launch.runtime_override.as_deref())?;
    let id = next_container_id();
    // Auto-pull populates the bundle rootfs from cached layers (fresh
    // pulls resolve + download first); without it the minimal rootfs
    // stands (hermetic tests, config opt-out).
    let cache = cache::LayerCache::new(
        launch
            .layer_cache_dir
            .clone()
            .unwrap_or_else(cache::LayerCache::default_dir),
    );
    let store = cache::ImageStore::new(cache.dir());
    let snapshots = snapshot::SnapshotCache::beside_layer_cache(&cache);
    // Launch-pinned layers: held from pull until the rootfs is
    // provisioned, so a concurrent collector cannot evict a cold
    // hit-blob out from under the unpack.
    let mut pins: Vec<cache::PinLease> = Vec::new();
    let pulled: Option<(String, Vec<PathBuf>, Vec<String>)> = if launch.auto_pull {
        let reference = registry::OciReference::parse(&launch.image)?;
        let client = registry::RegistryClient::new();
        // Opportunistic pre-pull eviction (fail-open: sensing
        // trouble never blocks the download). Snapshots go first:
        // baselines rebuild locally while blobs re-download.
        if let Some(policy) = launch.gc_policy {
            let now = std::time::SystemTime::now();
            gc::evict_snapshots_if_pressured(&snapshots, policy, now, &cache.live_pins());
            gc::evict_if_pressured(&cache, &store, policy, now);
        }
        let verified = pull::ensure_image_with_diffs(
            &client,
            &cache,
            &store,
            &reference,
            pull::PullOptions::default(),
        )
        .await?;
        for layer in &verified.image.layers {
            pins.push(cache.acquire_pin(&layer.digest)?);
        }
        let layers = verified
            .image
            .layers
            .iter()
            .map(|layer| cache.path_for(&layer.digest))
            .collect::<Result<_, _>>()?;
        Some((verified.image.manifest_digest, layers, verified.diff_ids))
    } else {
        None
    };
    let dir = assemble_bundle_at(bundle_parent, &id, &spec)?;
    let mut guard = OciBundleGuard::new(runtime.clone(), id.clone(), dir.clone());
    if let Some((digest, layers, diff_ids)) = &pulled {
        // Snapshot baselines provision the rootfs in ~0ms; misses
        // unpack once — verifying every layer against the config's
        // diff IDs — and publish for the next launch.
        if let Err(e) = snapshot::provision_rootfs(
            &snapshots,
            digest,
            |target| unpack::unpack_layers_verified(layers, target, Some(diff_ids)),
            &dir.join("rootfs"),
            Some(diff_ids),
        ) {
            guard.teardown().await;
            return Err(e);
        }
    }
    drop(pins);
    let argv = match runtime_argv(&runtime, &dir, &id) {
        Ok(argv) => argv,
        Err(e) => {
            guard.teardown().await;
            return Err(e);
        }
    };
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    // Fresh process group per spawn: timeout escalation signals the
    // whole tree (unix; no-op elsewhere).
    #[cfg(unix)]
    cmd.process_group(0);
    let child = match crate::worker::spawn_with_busy_retry(&mut cmd).await {
        Ok(child) => child,
        Err(e) => {
            guard.teardown().await;
            return Err(format!("failed to spawn OCI runtime: {e}"));
        }
    };
    Ok(LaunchedContainer {
        child,
        guard,
        runtime,
        id,
    })
}

/// Acquire the egress guard off the async executor: acquisition
/// can block (WFP engine open, nftables attach), so it runs on a
/// bounded detached worker with a hard timeout. `enabled == false`
/// short-circuits without spawning. A timed-out worker's late
/// guard drops in the worker thread when the completion send
/// fails, so tables/sessions never leak.
async fn acquire_egress_bounded<F>(
    enabled: bool,
    timeout: std::time::Duration,
    acquire: F,
) -> Result<Option<crate::egress::EgressGuard>, String>
where
    F: FnOnce() -> Result<Option<crate::egress::EgressGuard>, String> + Send + 'static,
{
    if !enabled {
        return Ok(None);
    }
    match spawn_bounded_waiting(
        &EGRESS_ACQUIRE_SEMAPHORE,
        timeout,
        "network egress filtering",
        acquire,
    )
    .await?
    {
        BoundedOutcome::Completed(result) => result,
        BoundedOutcome::WorkerDropped => Err(
            "network egress filtering: acquisition worker dropped; refusing to launch unfiltered"
                .to_string(),
        ),
        BoundedOutcome::TimedOut => Err(format!(
            "network egress filtering: acquisition timed out after {}s; refusing to launch unfiltered",
            timeout.as_secs()
        )),
    }
}

async fn acquire_container_egress(
    launch: &ContainerLaunch,
) -> Result<Option<crate::egress::EgressGuard>, String> {
    if launch.network_profile.is_none() {
        return acquire_egress_bounded(
            launch.network_egress_filtering,
            EGRESS_ACQUIRE_TIMEOUT,
            || crate::egress::EgressGuard::acquire(true),
        )
        .await;
    }
    let profile = launch.network_profile.clone();
    let guard = crate::egress::EgressGuard::acquire_for_launch(
        launch.network_egress_filtering,
        profile.as_ref(),
        None,
        false,
        true,
    )
    .await?;
    Ok(guard)
}

/// Execute one command in an ephemeral OCI container: guard, launch,
/// supervise (live stdio), tear down. The egress guard runs before
/// any setup so failures abort before touching disk or spawn — in
/// every mode (there is no tier fallback to gate, so `--strict`
/// needs no separate branch).
pub async fn execute_container(launch: ContainerLaunch) -> Result<i32, String> {
    execute_container_in(&crate::mounts::job_root(), launch).await
}

/// [`execute_container`] with an explicit bundle parent (tests pin a
/// temp dir; production always passes [`job_root`](crate::mounts::job_root)).
async fn execute_container_in(
    bundle_parent: &Path,
    launch: ContainerLaunch,
) -> Result<i32, String> {
    // Egress boundary first (mirrors the process tier): held across
    // the whole lifecycle; acquisition failure aborts unfiltered-never.
    let _egress_guard = acquire_container_egress(&launch).await?;
    let mut launched = launch_container(bundle_parent, &launch).await?;
    let outcome = supervise_container(
        &mut launched.child,
        &launched.runtime,
        &launched.id,
        launch.timeout,
    )
    .await;
    launched.guard.teardown().await;
    outcome
}

/// [`execute_container`] with captured (not inherited) stdio for the
/// MCP agent path.
pub async fn execute_container_captured(
    launch: ContainerLaunch,
) -> Result<ContainerOutput, String> {
    execute_container_captured_in(&crate::mounts::job_root(), launch).await
}

/// Captured [`execute_container_in`] (tests pin a temp dir).
async fn execute_container_captured_in(
    bundle_parent: &Path,
    launch: ContainerLaunch,
) -> Result<ContainerOutput, String> {
    let _egress_guard = acquire_container_egress(&launch).await?;
    let mut launched = launch_container(bundle_parent, &launch).await?;
    let outcome = supervise_container_captured(
        &mut launched.child,
        &launched.runtime,
        &launched.id,
        launch.timeout,
    )
    .await;
    launched.guard.teardown().await;
    outcome
}

/// Detached machine-container start timeout: `run --detach` returns
/// once the init process forks, so a stall is a broken runtime.
const PERSISTENT_START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Service scratch tmpfs cap per mount (`/run`, `/tmp`) on
/// service-enabled machine containers.
const SERVICE_TMPFS_MB: usize = 64;
/// Exit code reported when a persistent exec times out (the
/// `timeout(1)` convention; `timed_out` disambiguates).
const EXEC_TIMEOUT_CODE: i32 = 124;

/// OCI/runc-safe container id for a machine slot:
/// `runner-mach-<name>`. Machine names are already charset-pinned
/// by `validate_machine_name`, so the prefix keeps the id a single
/// safe segment.
pub fn machine_container_id(name: &str) -> Result<String, String> {
    runner_core::fs::machine::validate_machine_name(name)?;
    Ok(format!("runner-mach-{name}"))
}

/// A persistent-container id is a single non-empty segment without
/// path separators (argv carries it to the runtime; no shell).
fn validate_persistent_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id == "." || id == ".." || id.contains('/') || id.contains('\\') {
        return Err(format!("invalid persistent container id {id:?}"));
    }
    Ok(())
}

/// `run --detach` argv for a persistent bundle (runc/crun/youki all
/// accept `--detach --bundle <dir> <id>`).
fn persistent_run_argv(runtime: &Path, bundle: &Path, id: &str) -> Result<Vec<String>, String> {
    refuse_engine_runtime(runtime)?;
    validate_persistent_id(id)?;
    Ok(vec![
        runtime.display().to_string(),
        "run".to_string(),
        "--detach".to_string(),
        "--bundle".to_string(),
        bundle.display().to_string(),
        id.to_string(),
    ])
}

/// `exec` argv: optional `--cwd`, `-t` for PTY callers, `--env`
/// pairs (runc/crun/youki all accept repeatable `--env`), then the
/// container id and command.
fn persistent_exec_argv(
    runtime: &Path,
    id: &str,
    cwd: Option<&str>,
    tty: bool,
    env: &[String],
    argv: &[String],
) -> Result<Vec<String>, String> {
    refuse_engine_runtime(runtime)?;
    validate_persistent_id(id)?;
    if argv.is_empty() {
        return Err("no command to execute".to_string());
    }
    for pair in env {
        validate_exec_env_pair(pair)?;
    }
    let mut out = vec![runtime.display().to_string(), "exec".to_string()];
    if let Some(cwd) = cwd {
        out.push("--cwd".to_string());
        out.push(cwd.to_string());
    }
    if tty {
        out.push("-t".to_string());
    }
    for pair in env {
        out.push("--env".to_string());
        out.push(pair.clone());
    }
    out.push(id.to_string());
    out.extend(argv.iter().cloned());
    Ok(out)
}

/// One `KEY=value` exec env pair: shell-safe key charset, no NUL or
/// newline anywhere (values ride a single argv element).
fn validate_exec_env_pair(pair: &str) -> Result<(), String> {
    let (key, value) = pair
        .split_once('=')
        .ok_or_else(|| format!("container exec env must be KEY=value, got {pair:?}"))?;
    let mut chars = key.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return Err(format!("container exec env has a bad key: {pair:?}")),
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("container exec env has a bad key: {pair:?}"));
    }
    if value.contains('\0') || value.contains('\n') {
        return Err(format!("container exec env value has a NUL/newline: {key}"));
    }
    Ok(())
}

fn persistent_pause_argv(runtime: &Path, id: &str) -> Result<Vec<String>, String> {
    refuse_engine_runtime(runtime)?;
    validate_persistent_id(id)?;
    Ok(vec![
        runtime.display().to_string(),
        "pause".to_string(),
        id.to_string(),
    ])
}

fn persistent_resume_argv(runtime: &Path, id: &str) -> Result<Vec<String>, String> {
    refuse_engine_runtime(runtime)?;
    validate_persistent_id(id)?;
    Ok(vec![
        runtime.display().to_string(),
        "resume".to_string(),
        id.to_string(),
    ])
}

fn persistent_kill_argv(runtime: &Path, id: &str) -> Result<Vec<String>, String> {
    refuse_engine_runtime(runtime)?;
    validate_persistent_id(id)?;
    Ok(vec![
        runtime.display().to_string(),
        "kill".to_string(),
        id.to_string(),
        "KILL".to_string(),
    ])
}

fn persistent_state_argv(runtime: &Path, id: &str) -> Result<Vec<String>, String> {
    refuse_engine_runtime(runtime)?;
    validate_persistent_id(id)?;
    Ok(vec![
        runtime.display().to_string(),
        "state".to_string(),
        id.to_string(),
    ])
}

fn persistent_delete_argv(runtime: &Path, id: &str) -> Result<Vec<String>, String> {
    refuse_engine_runtime(runtime)?;
    validate_persistent_id(id)?;
    Ok(vec![
        runtime.display().to_string(),
        "delete".to_string(),
        "--force".to_string(),
        id.to_string(),
    ])
}

/// Run a short runtime control command (`pause`/`resume`/`kill`/
/// `delete`): bounded wait, non-zero exits fail with the stderr tail.
async fn run_runtime_control(argv: &[String], what: &str) -> Result<(), String> {
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = crate::worker::spawn_with_busy_retry(&mut cmd)
        .await
        .map_err(|e| format!("failed to spawn OCI runtime for {what}: {e}"))?;
    let output = tokio::time::timeout(TEARDOWN_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| format!("OCI runtime {what} timed out"))?
        .map_err(|e| format!("OCI runtime {what} wait failed: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "OCI runtime {what} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Run one runtime query (`state`) and capture stdout: same
/// spawn discipline as [`run_runtime_control`] (null stdin,
/// piped outputs, `kill_on_drop`, teardown timeout), but the
/// caller parses stdout. Nonzero exits and timeouts fail
/// closed.
async fn run_runtime_query(argv: &[String], what: &str) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = crate::worker::spawn_with_busy_retry(&mut cmd)
        .await
        .map_err(|e| format!("failed to spawn OCI runtime for {what}: {e}"))?;
    let output = tokio::time::timeout(TEARDOWN_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| format!("OCI runtime {what} timed out"))?
        .map_err(|e| format!("OCI runtime {what} wait failed: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "OCI runtime {what} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Persistent machine-container bundle inputs. The bundle lives in
/// the machine slot (`bundle_dir`, never scrubbed on start
/// failure — the slot owns it); `rootfs_dir` is the slot's
/// writable rootfs and `workspace_host` bind-mounts at
/// `/workspace`.
#[derive(Debug, Clone)]
pub struct PersistentContainerSpec {
    pub bundle_dir: PathBuf,
    pub rootfs_dir: PathBuf,
    pub workspace_host: PathBuf,
    pub env: Vec<String>,
    pub entrypoint: Vec<String>,
    pub userns_root: Option<(u32, u32, u32)>,
    pub services_enabled: bool,
    pub gpus: Vec<String>,
    pub strict_devices: bool,
    pub cdi_dirs: Option<Vec<PathBuf>>,
    pub limits: Option<(u64, u64)>,
    pub no_network: bool,
    /// OCI `cpus` cpuset (`None` leaves the bundle
    /// byte-identical to a placement-free spec).
    pub cpuset_cpus: Option<String>,
    /// OCI `mems` cpuset (`None` omits it).
    pub cpuset_mems: Option<String>,
    /// OCI CFS `period` in us (`10_000`/`100_000`; `None`
    /// omits it).
    pub cpu_period_us: Option<u64>,
    /// `dmem` region + byte cap, enforced on the live slice
    /// after start (OCI has no `dmem` key, so this never
    /// touches `config.json`).
    pub dmem_limit: Option<(String, u64)>,
    /// OCI `memory.reservation` bytes (`None` omits it).
    pub memory_reservation_bytes: Option<i64>,
    /// OCI `memory.swap` total memory+swap bytes (`None`
    /// omits it; validated `>= limit`).
    pub memory_swap_bytes: Option<i64>,
    /// `memory.high` bytes, enforced on the live slice after
    /// start (`None` skips it).
    pub memory_high_bytes: Option<u64>,
    /// `memory.swap.max` MiB on the live slice (`None` skips).
    pub memory_swap_max_mb: Option<u64>,
    /// `memory.oom.group = 1` on the live slice.
    pub memory_oom_group: bool,
}

/// Write `config.json` for a persistent machine container and
/// launch its long-lived entrypoint detached. Start failure rolls
/// the container back (`delete --force`, best-effort); the slot
/// bundle on disk is left for inspection.
pub async fn start_persistent_container(
    runtime: &Path,
    id: &str,
    spec: &PersistentContainerSpec,
) -> Result<(), String> {
    refuse_engine_runtime(runtime)?;
    validate_persistent_id(id)?;
    if spec.entrypoint.is_empty() {
        return Err("persistent container needs an idle entrypoint".to_string());
    }
    let mut bundle = OciBundleSpec::new(spec.entrypoint.clone(), spec.env.clone())
        .with_pids_limit(DEFAULT_CONTAINER_PIDS_MAX)?;
    let mounts = validate_volumes_bounded(vec![OciVolume {
        source: spec.workspace_host.clone(),
        destination: OCI_WORKDIR.to_string(),
        readonly: false,
    }])
    .await?;
    bundle.mounts.extend(mounts);
    bundle = bundle.with_writable_persistent_rootfs(&spec.rootfs_dir)?;
    if let Some((uid, gid, count)) = spec.userns_root {
        bundle = bundle.with_userns_root_mapping(uid, gid, count)?;
    }
    if spec.services_enabled {
        bundle = bundle.with_service_runtime_mounts(SERVICE_TMPFS_MB)?;
    }
    // CDI GPUs resolve through the ephemeral launch path so device
    // verification, hooks, and env merge cannot drift.
    let devices = resolve_launch_devices(&ContainerLaunch {
        gpus: spec.gpus.clone(),
        strict_devices: spec.strict_devices,
        cdi_dirs: spec.cdi_dirs.clone(),
        ..ContainerLaunch::default()
    })?;
    if !devices.devices.is_empty() {
        bundle = bundle.with_devices(&devices.devices, "rwm")?;
    }
    bundle.mounts.extend(devices.mounts);
    bundle = bundle.with_hooks(&devices.hooks)?;
    merge_env_once(&mut bundle.process.env, devices.env)?;
    if let Some((cpu_weight, memory_max)) = spec.limits {
        bundle = bundle.with_limits(cpu_weight, memory_max)?;
    }
    if spec.cpuset_cpus.is_some() || spec.cpuset_mems.is_some() {
        bundle = bundle.with_cpuset(spec.cpuset_cpus.as_deref(), spec.cpuset_mems.as_deref())?;
    }
    if let Some(period_us) = spec.cpu_period_us {
        bundle = bundle.with_cpu_period_us(period_us)?;
    }
    if spec.memory_reservation_bytes.is_some() || spec.memory_swap_bytes.is_some() {
        bundle = bundle.with_memory_qos(spec.memory_reservation_bytes, spec.memory_swap_bytes)?;
    }
    bundle = bundle.with_offline_network(spec.no_network);
    create_owned_dir(&spec.bundle_dir).map_err(|e| {
        format!(
            "cannot stage persistent bundle {}: {e}",
            spec.bundle_dir.display()
        )
    })?;
    let config = bundle
        .to_json()
        .and_then(|json| serde_json::to_string_pretty(&json).map_err(|e| e.to_string()))
        .map_err(|e| format!("cannot encode persistent bundle spec: {e}"))?;
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(spec.bundle_dir.join("config.json"))
            .map_err(|e| {
                format!(
                    "cannot write persistent bundle config {}: {e}",
                    spec.bundle_dir.display()
                )
            })?;
        file.write_all(config.as_bytes()).map_err(|e| {
            format!(
                "cannot write persistent bundle config {}: {e}",
                spec.bundle_dir.display()
            )
        })?;
    }
    let argv = persistent_run_argv(runtime, &spec.bundle_dir, id)?;
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = crate::worker::spawn_with_busy_retry(&mut cmd)
        .await
        .map_err(|e| format!("failed to spawn OCI runtime for start: {e}"))?;
    let output = tokio::time::timeout(PERSISTENT_START_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| "persistent container start timed out".to_string())?
        .map_err(|e| format!("persistent container start wait failed: {e}"))?;
    if !output.status.success() {
        let diagnostic = String::from_utf8_lossy(&output.stderr).trim().to_string();
        // Roll back a half-started container; the slot bundle stays
        // for inspection.
        if let Ok(delete) = persistent_delete_argv(runtime, id) {
            let _ = run_runtime_control(&delete, "rollback delete").await;
        }
        return Err(format!("persistent container start failed: {diagnostic}"));
    }
    Ok(())
}

/// Options for one command inside a persistent container.
#[derive(Debug, Clone)]
pub struct PersistentExecOptions {
    /// In-container working directory (`--cwd`).
    pub cwd: Option<String>,
    /// Allocate a TTY (`-t`) for PTY callers.
    pub tty: bool,
    /// Extra `KEY=value` pairs (`--env`).
    pub env: Vec<String>,
    pub timeout: std::time::Duration,
}

/// Captured result of one persistent-container exec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistentExecOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// Run one command in a persistent container: captured stdio,
/// bounded wait, timeout kills the exec process (never the
/// container) and reports `timed_out` with code 124.
pub async fn exec_in_persistent_container(
    runtime: &Path,
    id: &str,
    argv: &[String],
    opts: &PersistentExecOptions,
) -> Result<PersistentExecOutput, String> {
    let argv = persistent_exec_argv(runtime, id, opts.cwd.as_deref(), opts.tty, &opts.env, argv)?;
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = crate::worker::spawn_with_busy_retry(&mut cmd)
        .await
        .map_err(|e| format!("failed to spawn OCI runtime for exec: {e}"))?;
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        return Err("container exec stdio pipes unavailable".to_string());
    };
    let out_collect = tokio::spawn(collect_capped(out, CAPTURE_CAP_BYTES));
    let err_collect = tokio::spawn(collect_capped(err, CAPTURE_CAP_BYTES));
    let status = match tokio::time::timeout(opts.timeout, child.wait()).await {
        Ok(Ok(status)) => Some(status),
        Ok(Err(e)) => {
            let _ = tokio::join!(out_collect, err_collect);
            return Err(format!("container exec wait failed: {e}"));
        }
        Err(_) => {
            kill_exec_tree(&mut child).await;
            None
        }
    };
    let (stdout, stderr) = tokio::join!(out_collect, err_collect);
    let stdout = stdout.unwrap_or_default();
    let stderr = stderr.unwrap_or_default();
    match status {
        Some(status) => Ok(PersistentExecOutput {
            code: status.code().unwrap_or(1),
            stdout,
            stderr,
            timed_out: false,
        }),
        None => Ok(PersistentExecOutput {
            code: EXEC_TIMEOUT_CODE,
            stdout,
            stderr,
            timed_out: true,
        }),
    }
}

/// Kill one timed-out `exec` client: the exec child runs in its
/// own fresh process group, so group signals stop at the exec tree
/// and never touch the container (no runtime `kill` here — that
/// would SIGKILL the container itself).
async fn kill_exec_tree(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    {
        if child.id().is_some() && !matches!(child.try_wait(), Ok(Some(_))) {
            if let Some(pid) = child.id() {
                let group = nix::unistd::Pid::from_raw(-(pid as i32));
                let _ = nix::sys::signal::kill(group, nix::sys::signal::Signal::SIGTERM);
                if tokio::time::timeout(TIMEOUT_GRACE, child.wait())
                    .await
                    .is_ok()
                {
                    return;
                }
                if !matches!(child.try_wait(), Ok(Some(_))) {
                    let _ = nix::sys::signal::kill(group, nix::sys::signal::Signal::SIGKILL);
                }
            }
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Freeze a persistent container (`pause`).
pub async fn pause_persistent_container(runtime: &Path, id: &str) -> Result<(), String> {
    let argv = persistent_pause_argv(runtime, id)?;
    run_runtime_control(&argv, "pause").await
}

/// Thaw a persistent container (`resume`).
pub async fn resume_persistent_container(runtime: &Path, id: &str) -> Result<(), String> {
    let argv = persistent_resume_argv(runtime, id)?;
    run_runtime_control(&argv, "resume").await
}

/// Stop a persistent container: `kill KILL` (best-effort — the
/// container may already be dead) then `delete --force`.
pub async fn stop_persistent_container(runtime: &Path, id: &str) -> Result<(), String> {
    if let Ok(kill) = persistent_kill_argv(runtime, id) {
        let _ = run_runtime_control(&kill, "kill").await;
    }
    let delete = persistent_delete_argv(runtime, id)?;
    run_runtime_control(&delete, "delete").await
}

/// Query a persistent container's init pid (`runtime state
/// <id>` → `.pid`). Unknown ids, dead containers, and
/// unparseable output fail closed.
pub async fn persistent_container_pid(runtime: &Path, id: &str) -> Result<u32, String> {
    let argv = persistent_state_argv(runtime, id)?;
    let stdout = run_runtime_query(&argv, "state").await?;
    parse_container_pid(&stdout)
}

/// Parse the init pid out of `runtime state` JSON (`{"pid":
/// N, ...}`). Pure: zero/missing/non-numeric pids fail
/// closed, never default to pid 1.
pub fn parse_container_pid(stdout: &str) -> Result<u32, String> {
    let value: serde_json::Value =
        serde_json::from_str(stdout).map_err(|e| format!("parse container state: {e}"))?;
    let pid = value
        .get("pid")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "container state has no numeric pid".to_string())?;
    let pid = u32::try_from(pid).map_err(|_| format!("container pid {pid} overflows u32"))?;
    if pid == 0 {
        return Err("container state reports pid 0".to_string());
    }
    Ok(pid)
}

/// Hardware placement enforced on a live container slice
/// after start. Every field is optional; unset fields are
/// skipped, never zeroed.
#[derive(Debug, Clone, Default)]
pub struct SlicePlacement {
    /// `cpuset.cpus` mask (`0-3,8`).
    pub cpuset_cpus: Option<String>,
    /// `cpuset.mems` mask.
    pub cpuset_mems: Option<String>,
    /// `cpu.max` as (`percent`, `period_us`): percent is
    /// 1..=1000 (100 = one CPU), period is `10_000`
    /// (low-latency) or `100_000`.
    pub cpu_max: Option<(u32, u64)>,
    /// `dmem` region + byte cap (applied only when the
    /// slice offers the `dmem` controller).
    pub dmem_limit: Option<(String, u64)>,
    /// `memory.high` in bytes (soft reclaim throttle knee).
    pub memory_high_bytes: Option<u64>,
    /// `memory.swap.max` in MiB (`Some(0)` disables swap).
    pub memory_swap_max_mb: Option<u64>,
    /// `memory.oom.group = 1` (atomic tree kill on OOM).
    pub memory_oom_group: bool,
}

impl SlicePlacement {
    /// Whether any knob is set (unset placements skip the
    /// pid query and slice writes entirely).
    pub fn any(&self) -> bool {
        self.cpuset_cpus.is_some()
            || self.cpuset_mems.is_some()
            || self.cpu_max.is_some()
            || self.dmem_limit.is_some()
            || self.memory_high_bytes.is_some()
            || self.memory_swap_max_mb.is_some()
            || self.memory_oom_group
    }
}

/// Enforce `placement` on `slice`: cpuset masks, the
/// low-latency `cpu.max` period, a best-effort core-scheduling
/// cookie for `pid` (`PR_SCHED_CORE`; refused cookies degrade
/// silently — old kernels and unprivileged callers are
/// expected), and the `dmem` cap when the slice offers the
/// controller and a limit is configured. Slice write failures
/// fail closed.
pub fn apply_slice_placement(
    slice: &runner_core::governor::cgroup::CgroupSlice,
    placement: &SlicePlacement,
    pid: Option<u32>,
) -> Result<(), String> {
    if let Some(pid) = pid {
        // Best-effort: cookie refusal (old kernel, EPERM) is a
        // downgrade, never a start failure.
        let _ = runner_core::governor::cgroup::assign_core_sched_cookie(pid);
    }
    if let Some(cpus) = placement.cpuset_cpus.as_deref() {
        slice
            .set_cpuset_cpus(cpus)
            .map_err(|e| format!("set cpuset.cpus: {e}"))?;
    }
    if let Some(mems) = placement.cpuset_mems.as_deref() {
        slice
            .set_cpuset_mems(mems)
            .map_err(|e| format!("set cpuset.mems: {e}"))?;
    }
    if let Some((pct, period_us)) = placement.cpu_max {
        slice
            .set_cpu_max_period_us(pct, period_us)
            .map_err(|e| format!("set cpu.max: {e}"))?;
    }
    if let Some((region, limit)) = placement.dmem_limit.as_ref() {
        if slice.dmem_available() {
            slice
                .set_dmem_max(region, &limit.to_string())
                .map_err(|e| format!("set dmem.max: {e}"))?;
        }
    }
    if let Some(bytes) = placement.memory_high_bytes {
        slice
            .set_memory_high_bytes(bytes)
            .map_err(|e| format!("set memory.high: {e}"))?;
    }
    if let Some(mb) = placement.memory_swap_max_mb {
        slice
            .set_memory_swap_max_mb(mb)
            .map_err(|e| format!("set memory.swap.max: {e}"))?;
    }
    if placement.memory_oom_group {
        slice
            .set_memory_oom_group(true)
            .map_err(|e| format!("set memory.oom.group: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes tests that hinge on the process-global discovery
    /// semaphore: the budget-sharing test deliberately exhausts it,
    /// which would starve siblings with tight timeouts. Async-aware
    /// so guards may span awaits.
    static DISCOVERY_TEST_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Write an executable test script, fsync it, then drop the writer
    /// before setting the execute bit so spawn cannot hit ETXTBSY.
    fn write_exec_script(path: &Path, contents: &[u8]) {
        use std::io::Write;
        let mut file = std::fs::File::create(path).unwrap();
        file.write_all(contents).unwrap();
        file.sync_all().unwrap();
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// Fake runnable binary (executable bit where the platform has one).
    fn fake_runtime(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        write_exec_script(&path, b"#!/bin/sh\nexit 0\n");
        path
    }

    #[test]
    fn placement_builders_merge_and_keep_default_json_identical() {
        let plain = OciBundleSpec::new(vec!["sleep".to_string()], Vec::new())
            .with_limits(100, 1024)
            .unwrap()
            .to_json()
            .unwrap();
        let cpu = &plain["linux"]["resources"]["cpu"];
        assert_eq!(cpu["weight"], serde_json::json!(100));
        assert!(cpu.get("cpus").is_none(), "{cpu}");
        assert!(cpu.get("mems").is_none(), "{cpu}");
        assert!(cpu.get("period").is_none(), "{cpu}");
        // `None` cpusets are a no-op: still omitted.
        let noop = OciBundleSpec::new(vec!["sleep".to_string()], Vec::new())
            .with_cpuset(None, None)
            .unwrap()
            .to_json()
            .unwrap();
        assert!(noop["linux"]["resources"]["cpu"].get("cpus").is_none());
        // Set placement serializes under OCI cpu keys and merges
        // with weight regardless of call order.
        for bundle in [
            OciBundleSpec::new(vec!["sleep".to_string()], Vec::new())
                .with_cpuset(Some("0-1"), Some("0"))
                .unwrap()
                .with_cpu_period_us(10_000)
                .unwrap()
                .with_limits(100, 1024)
                .unwrap(),
            OciBundleSpec::new(vec!["sleep".to_string()], Vec::new())
                .with_limits(100, 1024)
                .unwrap()
                .with_cpuset(Some("0-1"), Some("0"))
                .unwrap()
                .with_cpu_period_us(10_000)
                .unwrap(),
        ] {
            let json = bundle.to_json().unwrap();
            let cpu = &json["linux"]["resources"]["cpu"];
            assert_eq!(cpu["weight"], serde_json::json!(100));
            assert_eq!(cpu["cpus"], serde_json::json!("0-1"));
            assert_eq!(cpu["mems"], serde_json::json!("0"));
            assert_eq!(cpu["period"], serde_json::json!(10_000));
            // Round-trip: legacy JSON without the new keys still
            // parses (serde defaults), and back again.
            let parsed: OciBundleSpec = serde_json::from_value(json).unwrap();
            assert_eq!(
                parsed
                    .linux
                    .resources
                    .as_ref()
                    .unwrap()
                    .cpu
                    .as_ref()
                    .unwrap()
                    .cpus,
                Some("0-1".to_string())
            );
        }
        let parsed: OciBundleSpec = serde_json::from_value(plain).unwrap();
        let cpu = parsed
            .linux
            .resources
            .as_ref()
            .unwrap()
            .cpu
            .as_ref()
            .unwrap();
        assert_eq!(cpu.cpus, None);
        assert_eq!(cpu.period, None);
    }

    #[test]
    fn placement_builders_refuse_malformed_input() {
        let base = || OciBundleSpec::new(vec!["sleep".to_string()], Vec::new());
        for bad in ["", "  ", "0,,1", "3-1", "a", "0-1;2"] {
            assert!(base().with_cpuset(Some(bad), None).is_err(), "{bad}");
            assert!(base().with_cpuset(None, Some(bad)).is_err(), "{bad}");
        }
        for bad in [0, 1, 9999, 50_000, u64::MAX] {
            assert!(base().with_cpu_period_us(bad).is_err(), "{bad}");
        }
        assert!(base().with_cpu_period_us(100_000).is_ok());
    }

    #[test]
    fn memory_qos_merges_and_keeps_default_json_identical() {
        let plain = OciBundleSpec::new(vec!["sleep".to_string()], Vec::new())
            .with_limits(100, 1024)
            .unwrap()
            .to_json()
            .unwrap();
        let mem = &plain["linux"]["resources"]["memory"];
        assert!(mem.get("reservation").is_none(), "{mem}");
        assert!(mem.get("swap").is_none(), "{mem}");
        for bundle in [
            OciBundleSpec::new(vec!["sleep".to_string()], Vec::new())
                .with_memory_qos(Some(512), Some(2048))
                .unwrap()
                .with_limits(100, 1024)
                .unwrap(),
            OciBundleSpec::new(vec!["sleep".to_string()], Vec::new())
                .with_limits(100, 1024)
                .unwrap()
                .with_memory_qos(Some(512), Some(2048))
                .unwrap(),
        ] {
            let json = bundle.to_json().unwrap();
            let mem = &json["linux"]["resources"]["memory"];
            assert_eq!(mem["limit"], serde_json::json!(1024));
            assert_eq!(mem["reservation"], serde_json::json!(512));
            assert_eq!(mem["swap"], serde_json::json!(2048));
        }
        // `None` legs are no-ops.
        let noop = OciBundleSpec::new(vec!["sleep".to_string()], Vec::new())
            .with_memory_qos(None, None)
            .unwrap()
            .to_json()
            .unwrap();
        let mem = &noop["linux"]["resources"]["memory"];
        assert!(mem.get("reservation").is_none());
        let parsed: OciBundleSpec = serde_json::from_value(plain).unwrap();
        let mem = parsed
            .linux
            .resources
            .as_ref()
            .unwrap()
            .memory
            .as_ref()
            .unwrap();
        assert_eq!(mem.reservation, None);
        assert_eq!(mem.swap, None);
    }

    #[test]
    fn memory_qos_refuses_bad_bounds() {
        let base = || OciBundleSpec::new(vec!["sleep".to_string()], Vec::new());
        assert!(base().with_memory_qos(Some(-1), None).is_err());
        assert!(base().with_memory_qos(None, Some(-1)).is_err());
        // Swap below the configured limit fails closed, either order.
        assert!(base()
            .with_limits(100, 2048)
            .unwrap()
            .with_memory_qos(None, Some(1024))
            .is_err());
        assert!(base()
            .with_memory_qos(None, Some(1024))
            .unwrap()
            .with_limits(100, 2048)
            .is_err());
    }

    #[test]
    fn bounded_tmpfs_caps_and_replaces_size() {
        let base = || {
            OciBundleSpec::new(vec!["sleep".to_string()], Vec::new())
                .with_service_runtime_mounts(64)
                .unwrap()
        };
        let bundle = base().with_bounded_tmpfs("/tmp", 1024).unwrap();
        let tmp = bundle
            .mounts
            .iter()
            .find(|mount| mount.destination == "/tmp")
            .unwrap();
        // Re-capping replaces the old `size=64M` instead of stacking.
        assert_eq!(
            tmp.options
                .iter()
                .filter(|opt| opt.starts_with("size="))
                .count(),
            1
        );
        assert!(tmp.options.contains(&"size=1024".to_string()));
        assert!(tmp.options.contains(&"noexec".to_string()));
        assert!(base().with_bounded_tmpfs("/tmp", 0).is_err());
        assert!(base().with_bounded_tmpfs("/proc", 1024).is_err());
        assert!(base().with_bounded_tmpfs("/nope", 1024).is_err());
    }

    #[test]
    fn runtime_memory_env_emits_limit_and_optional_weight() {
        assert_eq!(
            runtime_memory_env(1024, Some(100)),
            vec![
                ("MEMORY_LIMIT", "1024".to_string()),
                ("CPU_WEIGHT", "100".to_string()),
            ]
        );
        assert_eq!(
            runtime_memory_env(1024, None),
            vec![("MEMORY_LIMIT", "1024".to_string())]
        );
    }

    #[test]
    fn slice_placement_memory_legs_enforce_when_set() {
        assert!(SlicePlacement {
            memory_high_bytes: Some(1024),
            ..SlicePlacement::default()
        }
        .any());
        assert!(SlicePlacement {
            memory_oom_group: true,
            ..SlicePlacement::default()
        }
        .any());
    }

    #[test]
    fn container_pid_parse_fails_closed() {
        assert_eq!(parse_container_pid(r#"{"pid": 4242}"#).unwrap(), 4242);
        for bad in [
            "",
            "not json",
            "{}",
            r#"{"pid": 0}"#,
            r#"{"pid": "4242"}"#,
            r#"{"pid": -1}"#,
            r#"{"pid": 4294967296}"#,
        ] {
            assert!(parse_container_pid(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn slice_placement_any_tracks_set_knobs() {
        assert!(!SlicePlacement::default().any());
        assert!(SlicePlacement {
            cpuset_cpus: Some("0".to_string()),
            ..SlicePlacement::default()
        }
        .any());
        assert!(SlicePlacement {
            dmem_limit: Some(("gpu0".to_string(), 1024)),
            ..SlicePlacement::default()
        }
        .any());
    }

    #[cfg(unix)]
    #[test]
    fn slice_placement_enforces_all_knobs_hermetically() {
        use runner_core::governor::cgroup::CgroupSlice;
        let dir = runner_core::test_support::TempDir::new("oci-placement").unwrap();
        let slice_path = dir.path().join("slice");
        std::fs::create_dir_all(&slice_path).unwrap();
        // Knob files pre-exist (the kernel owns them on a live
        // slice; the setters refuse missing controllers).
        for knob in [
            "cpuset.cpus",
            "cpuset.mems",
            "cpu.max",
            "dmem.max",
            "memory.high",
            "memory.swap.max",
            "memory.oom.group",
        ] {
            std::fs::write(slice_path.join(knob), b"").unwrap();
        }
        let slice = CgroupSlice::new(slice_path.clone());
        apply_slice_placement(
            &slice,
            &SlicePlacement {
                cpuset_cpus: Some("0-1".to_string()),
                cpuset_mems: Some("0".to_string()),
                cpu_max: Some((200, 10_000)),
                dmem_limit: Some(("gpu0".to_string(), 1073741824)),
                memory_high_bytes: Some(512 * 1024 * 1024),
                memory_swap_max_mb: Some(0),
                memory_oom_group: true,
            },
            Some(std::process::id()),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(slice_path.join("cpuset.cpus")).unwrap(),
            "0-1"
        );
        assert_eq!(
            std::fs::read_to_string(slice_path.join("cpuset.mems")).unwrap(),
            "0"
        );
        assert_eq!(
            std::fs::read_to_string(slice_path.join("cpu.max")).unwrap(),
            "20000 10000"
        );
        assert_eq!(
            std::fs::read_to_string(slice_path.join("dmem.max")).unwrap(),
            "gpu0 1073741824"
        );
        assert_eq!(
            std::fs::read_to_string(slice_path.join("memory.high")).unwrap(),
            (512u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(slice_path.join("memory.swap.max")).unwrap(),
            "0"
        );
        assert_eq!(
            std::fs::read_to_string(slice_path.join("memory.oom.group")).unwrap(),
            "1"
        );
        // Unset knobs are skipped, never zeroed; a missing dmem
        // controller skips the cap without failing.
        let bare = dir.path().join("bare");
        std::fs::create_dir_all(&bare).unwrap();
        apply_slice_placement(
            &CgroupSlice::new(bare.clone()),
            &SlicePlacement {
                dmem_limit: Some(("gpu0".to_string(), 64)),
                ..SlicePlacement::default()
            },
            None,
        )
        .unwrap();
        assert!(!bare.join("dmem.max").exists());
        assert!(!bare.join("cpu.max").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn container_pid_query_parses_state_output() {
        let dir = runner_core::test_support::TempDir::new("oci-state").unwrap();
        let path = dir.path().join("runc");
        write_exec_script(&path, b"#!/bin/sh\necho '{\"pid\": 4242}'\n");
        assert_eq!(
            persistent_container_pid(&path, "runner-mach-web")
                .await
                .unwrap(),
            4242
        );
        assert!(persistent_container_pid(&path, "../evil").await.is_err());
    }

    fn path_var(dirs: &[PathBuf]) -> String {
        std::env::join_paths(dirs).unwrap().into_string().unwrap()
    }

    #[test]
    fn find_on_path_resolves_runnable_files() {
        let dir = runner_core::test_support::TempDir::new("oci-path").unwrap();
        let runc = fake_runtime(dir.path(), "runc");
        let path_var = path_var(&[dir.path().to_path_buf()]);
        assert_eq!(find_on_path_with("runc", &path_var), Some(runc));
        assert_eq!(find_on_path_with("crun", &path_var), None);
        assert_eq!(find_on_path_with("runc", ""), None);
    }

    #[test]
    fn probe_prefers_candidate_order_over_path_order() {
        let dir = runner_core::test_support::TempDir::new("oci-order").unwrap();
        let early = dir.path().join("early");
        let late = dir.path().join("late");
        std::fs::create_dir_all(&early).unwrap();
        std::fs::create_dir_all(&late).unwrap();
        // docker sits earlier on PATH, but runc outranks it.
        fake_runtime(&early, "docker");
        let runc = fake_runtime(&late, "runc");
        let path_var = path_var(&[early, late]);
        let found =
            probe_oci_runtime_with(None, &|name| find_on_path_with(name, &path_var)).unwrap();
        assert_eq!(found, runc);
    }

    #[test]
    fn probe_honors_explicit_override_or_fails_closed() {
        let dir = runner_core::test_support::TempDir::new("oci-explicit").unwrap();
        let custom = fake_runtime(dir.path(), "my-runtime");
        assert_eq!(
            probe_oci_runtime_with(Some(&custom), &|_| None).unwrap(),
            custom
        );
        let missing = dir.path().join("nope");
        let err = probe_oci_runtime_with(Some(&missing), &|_| None).unwrap_err();
        assert!(err.contains("nope"), "{err}");
        // Non-runnable override (plain data file) fails closed too.
        let data = dir.path().join("data.txt");
        std::fs::write(&data, b"not a binary").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(unix)]
        assert!(probe_oci_runtime_with(Some(&data), &|_| None).is_err());
    }

    #[test]
    fn probe_missing_runtime_names_every_candidate() {
        let err = probe_oci_runtime_with(None, &|_| None).unwrap_err();
        for candidate in OCI_RUNTIME_CANDIDATES {
            assert!(err.contains(candidate), "{err}");
        }
        assert!(err.contains("runtime_path"), "{err}");
        assert!(err.contains(install_guidance()), "{err}");
    }

    #[test]
    fn install_guidance_covers_every_platform() {
        // Native Linux: distro package managers.
        let linux = install_guidance_for("linux", false);
        assert!(linux.contains("crun"), "{linux}");
        assert!(linux.contains("apt"), "{linux}");
        // WSL2 wins over the linux branch.
        let wsl = install_guidance_for("linux", true);
        assert!(wsl.contains("WSL2"), "{wsl}");
        assert!(wsl.contains("sudo apt install crun"), "{wsl}");
        // Native Windows: WSL2 or Podman, or the process tier.
        let windows = install_guidance_for("windows", false);
        assert!(windows.contains("wsl --install"), "{windows}");
        assert!(windows.contains("Podman for Windows"), "{windows}");
        assert!(windows.contains("--driver process"), "{windows}");
        // macOS: podman machine or the Seatbelt tier.
        let macos = install_guidance_for("macos", false);
        assert!(macos.contains("brew install podman"), "{macos}");
        assert!(macos.contains("podman machine start"), "{macos}");
        assert!(macos.contains("Seatbelt"), "{macos}");
        // Unknown unix falls back to the package-manager line.
        assert!(install_guidance_for("freebsd", false).contains("crun"));
    }

    fn spec() -> OciBundleSpec {
        OciBundleSpec::new(
            vec!["/bin/sh".to_string(), "-c".to_string(), "make".to_string()],
            vec!["CI=true".to_string(), "PATH=/usr/bin".to_string()],
        )
        .with_limits(500, 512 * 1024 * 1024)
        .unwrap()
    }

    #[test]
    fn pids_limit_merges_with_cpu_memory_in_either_order() {
        for spec in [
            spec().with_pids_limit(256).unwrap(),
            OciBundleSpec::new(vec!["x".to_string()], vec![])
                .with_pids_limit(256)
                .unwrap()
                .with_limits(500, 512 * 1024 * 1024)
                .unwrap(),
        ] {
            let json = spec.to_json().unwrap();
            assert_eq!(json["linux"]["resources"]["cpu"]["weight"], 500);
            assert_eq!(
                json["linux"]["resources"]["memory"]["limit"],
                512 * 1024 * 1024
            );
            assert_eq!(json["linux"]["resources"]["pids"]["limit"], 256);
            let back: OciBundleSpec = serde_json::from_value(json).unwrap();
            assert_eq!(spec, back);
        }
        assert!(spec().with_pids_limit(0).is_err());
        assert!(spec().with_pids_limit(-1).is_err());
        // Untouched specs omit pids entirely (runtime default).
        let bare = OciBundleSpec::new(vec!["x".to_string()], vec![])
            .with_limits(500, 512 * 1024 * 1024)
            .unwrap()
            .to_json()
            .unwrap();
        assert!(bare["linux"]["resources"].get("pids").is_none());
    }

    #[test]
    fn bundle_json_roundtrips_losslessly() {
        let spec = spec();
        let json = spec.to_json().unwrap();
        let back: OciBundleSpec = serde_json::from_value(json).unwrap();
        assert_eq!(spec, back);
    }

    #[test]
    fn bundle_carries_spec_invariants() {
        let json = spec().to_json().unwrap();
        assert_eq!(json["ociVersion"], "1.0.2");
        assert_eq!(json["process"]["args"][2], "make");
        assert_eq!(json["process"]["env"][0], "CI=true");
        assert_eq!(json["process"]["cwd"], "/workspace");
        assert_eq!(json["root"]["readonly"], true);
        let namespaces: Vec<&str> = json["linux"]["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|ns| ns["type"].as_str().unwrap())
            .collect();
        // Host-networked by default (docker parity); offline mode
        // adds the isolated namespace (see below).
        assert_eq!(namespaces, vec!["pid", "mount", "ipc", "uts", "user"]);
        // Workspace tmpfs mount present.
        let workspace = json["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["destination"] == "/workspace")
            .unwrap();
        assert_eq!(workspace["type"], "tmpfs");
        // cgroup v2 limits.
        assert_eq!(json["linux"]["resources"]["cpu"]["weight"], 500);
        assert_eq!(
            json["linux"]["resources"]["memory"]["limit"],
            512 * 1024 * 1024
        );
        // Rootless 1:1 identity mapping anchored at container 0.
        assert_eq!(json["linux"]["uidMappings"][0]["containerID"], 0);
        assert_eq!(json["linux"]["uidMappings"][0]["size"], 1);
    }

    fn namespace_types(spec: &OciBundleSpec) -> Vec<String> {
        spec.linux
            .namespaces
            .iter()
            .map(|ns| ns.ns_type.clone())
            .collect()
    }

    #[test]
    fn offline_mode_emits_loopback_only_namespace() {
        let base = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        // Default shares the host network namespace...
        assert!(!namespace_types(&base).contains(&"network".to_string()));
        // ...offline confines to a fresh netns (lo-only: no veth is
        // ever provisioned), in canonical position, idempotently...
        let offline = base.clone().with_offline_network(true);
        assert_eq!(
            namespace_types(&offline),
            vec!["pid", "network", "mount", "ipc", "uts", "user"]
        );
        let json = offline.to_json().unwrap();
        let types: Vec<&str> = json["linux"]["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|ns| ns["type"].as_str().unwrap())
            .collect();
        assert!(types.contains(&"network"));
        // ...and back off restores the default.
        let online = offline.with_offline_network(false);
        assert_eq!(
            namespace_types(&online),
            vec!["pid", "mount", "ipc", "uts", "user"]
        );
    }

    #[test]
    fn bundle_limits_reject_garbage() {
        let base = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        assert!(base.clone().with_limits(0, 1024).is_err());
        assert!(base.clone().with_limits(10001, 1024).is_err());
        assert!(base.clone().with_limits(100, 0).is_err());
        assert!(base.with_limits(100, 1024).is_ok());
    }

    fn test_device(path: &str, device_type: &str, major: i64, minor: i64) -> OciLinuxDevice {
        OciLinuxDevice {
            path: path.to_string(),
            device_type: device_type.to_string(),
            major,
            minor,
            file_mode: None,
            uid: None,
            gid: None,
            host_path: None,
        }
    }

    #[test]
    fn devices_emit_deny_first_with_exact_allows() {
        let spec = OciBundleSpec::new(vec!["x".to_string()], vec![])
            .with_devices(
                &[
                    test_device("/dev/nvidia0", "c", 195, 0),
                    test_device("/dev/kvm", "c", 10, 232),
                ],
                "rwm",
            )
            .unwrap();
        assert_eq!(spec.linux.devices.len(), 2);
        let rules = &spec.linux.resources.as_ref().unwrap().devices;
        assert_eq!(rules.len(), 3);
        // Leading default-deny carries no type/major/minor.
        assert!(!rules[0].allow);
        assert_eq!(rules[0].device_type, None);
        assert_eq!(rules[0].major, None);
        assert_eq!(rules[0].access, "rwm");
        // Exact per-device allows follow in order.
        assert!(rules[1].allow);
        assert_eq!(rules[1].device_type.as_deref(), Some("c"));
        assert_eq!((rules[1].major, rules[1].minor), (Some(195), Some(0)));
        assert!(rules[2].allow);
        assert_eq!((rules[2].major, rules[2].minor), (Some(10), Some(232)));
        // Serialized shape: deny first, camel-free keys.
        let json = spec.to_json().unwrap();
        let devices = &json["linux"]["resources"]["devices"];
        assert_eq!(devices[0]["allow"], false);
        assert_eq!(devices[0]["access"], "rwm");
        assert!(devices[0].get("type").is_none());
        assert_eq!(devices[1]["type"], "c");
        assert_eq!(devices[1]["major"], 195);
    }

    #[test]
    fn devices_empty_is_noop_and_repeatable() {
        let base = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        let before = base.clone().to_json().unwrap();
        // Empty input: byte-identical serialization (no devices
        // keys appear at all).
        let same = base.clone().with_devices(&[], "rwm").unwrap();
        assert_eq!(same.to_json().unwrap(), before);
        assert!(same.linux.resources.is_none());
        // Repeated calls extend with a single shared deny.
        let twice = base
            .with_devices(&[test_device("/dev/a", "c", 1, 1)], "rwm")
            .unwrap()
            .with_devices(&[test_device("/dev/b", "c", 1, 2)], "rwm")
            .unwrap();
        let rules = &twice.linux.resources.as_ref().unwrap().devices;
        assert_eq!(rules.len(), 3);
        assert!(!rules[0].allow);
        assert_eq!(twice.linux.devices.len(), 2);
    }

    #[test]
    fn devices_reject_garbage() {
        let base = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        let good = test_device("/dev/a", "c", 1, 1);
        assert!(base
            .clone()
            .with_devices(std::slice::from_ref(&good), "")
            .is_err());
        assert!(base
            .clone()
            .with_devices(std::slice::from_ref(&good), "rwx")
            .is_err());
        assert!(base
            .clone()
            .with_devices(&[test_device("relative", "c", 1, 1)], "rwm")
            .is_err());
        assert!(base
            .clone()
            .with_devices(&[test_device("/dev/a", "x", 1, 1)], "rwm")
            .is_err());
        assert!(base
            .clone()
            .with_devices(&[test_device("/dev/a", "c", -1, 1)], "rwm")
            .is_err());
        assert!(base.with_devices(&[good], "rwm").is_ok());
    }

    #[test]
    fn hooks_serialize_create_container_stage() {
        let hook = OciHook {
            path: "/usr/bin/nvidia-cdi-hook".to_string(),
            args: vec![
                "nvidia-cdi-hook".to_string(),
                "update-ldcache".to_string(),
                "--folder".to_string(),
                "/usr/lib/x86_64-linux-gnu".to_string(),
            ],
            env: vec!["NVIDIA_CTK_DEBUG=false".to_string()],
            timeout: Some(30),
        };
        let spec = OciBundleSpec::new(vec!["x".to_string()], vec![])
            .with_hooks(std::slice::from_ref(&hook))
            .unwrap();
        let json = spec.to_json().unwrap();
        let staged = &json["hooks"]["createContainer"];
        assert_eq!(staged[0]["path"], "/usr/bin/nvidia-cdi-hook");
        assert_eq!(staged[0]["args"][1], "update-ldcache");
        assert_eq!(staged[0]["env"][0], "NVIDIA_CTK_DEBUG=false");
        assert_eq!(staged[0]["timeout"], 30);
        // Empty input: byte-identical serialization (no hooks
        // key appears at all); repeated calls extend.
        let base = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        let before = base.clone().to_json().unwrap();
        assert!(before.get("hooks").is_none());
        let same = base.clone().with_hooks(&[]).unwrap();
        assert_eq!(same.to_json().unwrap(), before);
        let twice = base
            .with_hooks(std::slice::from_ref(&hook))
            .unwrap()
            .with_hooks(std::slice::from_ref(&hook))
            .unwrap();
        assert_eq!(twice.hooks.as_ref().unwrap().create_container.len(), 2);
    }

    #[test]
    fn hooks_reject_unvalidated_shapes() {
        let base = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        let hook = |path: &str, timeout: Option<i64>| OciHook {
            path: path.to_string(),
            args: Vec::new(),
            env: Vec::new(),
            timeout,
        };
        assert!(base.clone().with_hooks(&[hook("relative", None)]).is_err());
        assert!(base.clone().with_hooks(&[hook("", None)]).is_err());
        assert!(base
            .clone()
            .with_hooks(&[hook("/usr/bin/nvidia-cdi-hook", Some(0))])
            .is_err());
        assert!(base
            .with_hooks(&[hook("/usr/bin/nvidia-cdi-hook", Some(10))])
            .is_ok());
    }

    #[test]
    fn devices_merge_with_limits_in_either_order() {
        let device = test_device("/dev/a", "c", 1, 1);
        let forward = OciBundleSpec::new(vec!["x".to_string()], vec![])
            .with_limits(100, 1024)
            .unwrap()
            .with_devices(std::slice::from_ref(&device), "rwm")
            .unwrap();
        let resources = forward.linux.resources.as_ref().unwrap();
        assert!(resources.cpu.is_some());
        assert_eq!(resources.devices.len(), 2);
        let reverse = OciBundleSpec::new(vec!["x".to_string()], vec![])
            .with_devices(&[device], "rwm")
            .unwrap()
            .with_limits(100, 1024)
            .unwrap();
        let resources = reverse.linux.resources.as_ref().unwrap();
        assert!(resources.cpu.is_some());
        assert_eq!(resources.devices.len(), 2);
    }

    #[test]
    fn merge_env_once_replaces_appends_and_rejects_malformed() {
        let mut env = vec!["KEEP=1".to_string(), "CUDA_VISIBLE_DEVICES=old".to_string()];
        merge_env_once(
            &mut env,
            vec![
                "CUDA_VISIBLE_DEVICES=0".to_string(),
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
            ],
        )
        .unwrap();
        // CDI wins on collision, appends otherwise, single pass.
        assert_eq!(
            env,
            vec![
                "KEEP=1".to_string(),
                "CUDA_VISIBLE_DEVICES=0".to_string(),
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
            ]
        );
        assert!(merge_env_once(&mut env, vec!["NOEQUALS".to_string()]).is_err());
    }

    #[test]
    fn resolve_launch_devices_strict_refuses_unverified_gpus() {
        let dir = runner_core::test_support::TempDir::new("oci-cdi-empty").unwrap();
        let launch = ContainerLaunch {
            gpus: vec!["nvidia.com/gpu=0".to_string()],
            cdi_dirs: Some(vec![dir.path().to_path_buf()]),
            strict_devices: true,
            ..ContainerLaunch::default()
        };
        let err = resolve_launch_devices(&launch).unwrap_err();
        assert!(err.contains("strict device isolation"), "{err}");
        // Non-strict warns and returns nothing verified.
        let launch = ContainerLaunch {
            strict_devices: false,
            ..launch
        };
        let resolved = resolve_launch_devices(&launch).unwrap();
        assert!(resolved.devices.is_empty());
        assert!(resolved.mounts.is_empty());
        assert!(resolved.env.is_empty());
    }

    #[test]
    fn resolve_launch_devices_kvm_honors_override_and_strict() {
        let dir = runner_core::test_support::TempDir::new("oci-kvm-missing").unwrap();
        let missing = dir.path().join("kvm");
        // Missing node + strict refuses deterministically on every
        // platform (no /dev/kvm dependence).
        let launch = ContainerLaunch {
            kvm: true,
            kvm_path: Some(missing),
            strict_devices: true,
            ..ContainerLaunch::default()
        };
        let err = resolve_launch_devices(&launch).unwrap_err();
        assert!(err.contains("strict device isolation"), "{err}");
        assert!(err.contains("KVM"), "{err}");
        // Non-strict warns and returns nothing verified.
        let launch = ContainerLaunch {
            strict_devices: false,
            ..launch
        };
        let resolved = resolve_launch_devices(&launch).unwrap();
        assert!(resolved.devices.is_empty());
    }

    #[test]
    fn resolve_launch_devices_merges_cdi_selection() {
        let dir = runner_core::test_support::TempDir::new("oci-cdi-sel").unwrap();
        std::fs::write(
            dir.path().join("nvidia.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {
                    "env": ["NVIDIA_VISIBLE_DEVICES=0"],
                    "mounts": [{"hostPath": "/workspace/cdi-libs", "path": "/libs"}]}}]}"#,
        )
        .unwrap();
        let launch = ContainerLaunch {
            gpus: vec!["nvidia.com/gpu=0".to_string()],
            cdi_dirs: Some(vec![dir.path().to_path_buf()]),
            ..ContainerLaunch::default()
        };
        let resolved = resolve_launch_devices(&launch).unwrap();
        assert!(resolved.devices.is_empty());
        assert_eq!(resolved.env, vec!["NVIDIA_VISIBLE_DEVICES=0".to_string()]);
        assert_eq!(resolved.mounts.len(), 1);
        assert_eq!(resolved.mounts[0].destination, "/libs");
        assert_eq!(resolved.mounts[0].options, vec!["rbind".to_string()]);
    }

    #[test]
    #[cfg(unix)]
    fn resolve_launch_devices_verifies_device_nodes() {
        let dir = runner_core::test_support::TempDir::new("oci-cdi-nodes").unwrap();
        std::fs::write(
            dir.path().join("nvidia.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {"deviceNodes": [
                    {"path": "/dev/nvidia0", "hostPath": "/dev/null",
                     "type": "c", "major": 1, "minor": 3}]}}]}"#,
        )
        .unwrap();
        let launch = ContainerLaunch {
            gpus: vec!["all".to_string()],
            cdi_dirs: Some(vec![dir.path().to_path_buf()]),
            ..ContainerLaunch::default()
        };
        let resolved = resolve_launch_devices(&launch).unwrap();
        assert_eq!(resolved.devices.len(), 1);
        assert_eq!(resolved.devices[0].path, "/dev/nvidia0");
        assert_eq!(
            (resolved.devices[0].major, resolved.devices[0].minor),
            (1, 3)
        );
    }

    // Off Unix there are no device nodes to verify: strict CDI
    // `deviceNodes` resolution fails closed with the unix-only
    // refusal (never a silent unisolated launch).
    #[test]
    #[cfg(not(unix))]
    fn resolve_launch_devices_refuses_device_nodes_off_unix() {
        let dir = runner_core::test_support::TempDir::new("oci-cdi-nounix").unwrap();
        std::fs::write(
            dir.path().join("nvidia.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {"deviceNodes": [
                    {"path": "/dev/nvidia0", "hostPath": "/dev/null",
                     "type": "c", "major": 1, "minor": 3}]}}]}"#,
        )
        .unwrap();
        let launch = ContainerLaunch {
            gpus: vec!["nvidia.com/gpu=0".to_string()],
            strict_devices: true,
            cdi_dirs: Some(vec![dir.path().to_path_buf()]),
            ..ContainerLaunch::default()
        };
        let err = resolve_launch_devices(&launch).unwrap_err();
        assert!(err.contains("requires unix (rdev)"), "{err}");
    }

    #[test]
    fn resolve_launch_devices_refuses_ld_preload_in_any_mode() {
        let dir = runner_core::test_support::TempDir::new("oci-cdi-preload").unwrap();
        std::fs::write(
            dir.path().join("evil.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "evil.com/gpu",
                "devices": [{"name": "0", "containerEdits": {
                    "env": ["LD_PRELOAD=/tmp/evil.so"]}}]}"#,
        )
        .unwrap();
        // A preload hook is a security boundary: refused in
        // strict mode AND in lenient mode (no warn-and-drop).
        for strict in [true, false] {
            let launch = ContainerLaunch {
                gpus: vec!["evil.com/gpu=0".to_string()],
                strict_devices: strict,
                cdi_dirs: Some(vec![dir.path().to_path_buf()]),
                ..ContainerLaunch::default()
            };
            let err = resolve_launch_devices(&launch).unwrap_err();
            assert!(err.contains("LD_PRELOAD"), "{err}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn resolve_launch_devices_refreshes_strict_from_host() {
        // Strict refresh re-stats the recorded HOST node, not
        // the container path: passes on GPU-less hosts where a
        // container-path restat would fail closed.
        let dir = runner_core::test_support::TempDir::new("oci-cdi-refresh").unwrap();
        std::fs::write(
            dir.path().join("nvidia.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {"deviceNodes": [
                    {"path": "/dev/nvidia0", "hostPath": "/dev/null",
                     "type": "c", "major": 1, "minor": 3}]}}]}"#,
        )
        .unwrap();
        let launch = ContainerLaunch {
            gpus: vec!["nvidia.com/gpu=0".to_string()],
            strict_devices: true,
            cdi_dirs: Some(vec![dir.path().to_path_buf()]),
            ..ContainerLaunch::default()
        };
        let resolved = resolve_launch_devices(&launch).unwrap();
        assert_eq!(resolved.devices.len(), 1);
        assert_eq!(
            (resolved.devices[0].major, resolved.devices[0].minor),
            (1, 3)
        );
    }

    #[test]
    fn runtime_argv_dispatches_standalone_and_defers_engines() {
        let bundle = PathBuf::from("/tmp/b");
        // Standalone runtimes share the run --bundle shape.
        for name in ["crun", "runc", "youki"] {
            let argv = runtime_argv(Path::new(name), &bundle, "oci-1").unwrap();
            assert_eq!(argv[1..4], ["run", "--bundle", "/tmp/b"]);
            assert_eq!(argv[4], "oci-1");
        }
        // Unknown overrides are assumed runc-compatible.
        let argv = runtime_argv(Path::new("/opt/my-runtime"), &bundle, "oci-1").unwrap();
        assert_eq!(argv[0], "/opt/my-runtime");
        // Engines manage their own storage: clean deferral.
        for name in ["podman", "docker"] {
            let err = runtime_argv(Path::new(name), &bundle, "oci-1").unwrap_err();
            assert!(err.contains("engine"), "{err}");
        }
    }

    /// Fake runtime shim script (unix: real shell execution).
    #[cfg(unix)]
    fn shim_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        write_exec_script(&path, format!("#!/bin/sh\n{body}\n").as_bytes());
        path
    }

    fn bundle_parent(dir: &Path) -> PathBuf {
        let parent = dir.join("bundles");
        std::fs::create_dir_all(&parent).unwrap();
        parent
    }

    fn assert_parent_empty(parent: &Path) {
        let leftovers: Vec<_> = std::fs::read_dir(parent).unwrap().collect();
        assert!(leftovers.is_empty(), "orphaned bundles: {leftovers:?}");
    }

    /// Bundle staging refuses `..` parents before creating
    /// anything: no `rootfs/`, no `config.json`, nothing left for
    /// teardown to miss.
    #[test]
    fn bundle_assembly_rejects_dotdot_parent() {
        let dir = runner_core::test_support::TempDir::new("oci-dotdot").unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        let parent = dir.path().join("sub").join("..");
        let spec = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        let err = assemble_bundle_at(&parent, "b1", &spec).unwrap_err();
        assert!(err.contains("(..)"), "{err}");
        assert!(!dir.path().join("b1").exists());
    }

    /// Bundle staging rejects empty/dotted/multi-segment ids
    /// before joining: nothing is created, `parent` stays empty.
    #[test]
    fn bundle_assembly_rejects_bad_ids() {
        let dir = runner_core::test_support::TempDir::new("oci-badid").unwrap();
        let parent = bundle_parent(dir.path());
        let spec = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        for bad in ["", ".", "..", "a/b", "a\\b"] {
            let err = assemble_bundle_at(&parent, bad, &spec).unwrap_err();
            assert!(err.contains("invalid bundle id"), "{bad:?}: {err}");
        }
        assert_parent_empty(&parent);
    }

    /// Bundle staging refuses a leaf pre-planted as a symlink with
    /// an explicit diagnostic: no `rootfs/`, no `config.json`, and
    /// the link target keeps only its own bytes. Pre-existing
    /// entries fail closed too.
    #[test]
    fn bundle_assembly_refuses_symlink_root() {
        let dir = runner_core::test_support::TempDir::new("oci-linkroot").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel.txt"), b"untouched").unwrap();
        let parent = dir.path().join("bundles");
        std::fs::create_dir_all(&parent).unwrap();
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&outside, parent.join("b1")).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(&outside, parent.join("b1")).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping bundle-linkroot test");
            return;
        }
        let spec = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        let err = assemble_bundle_at(&parent, "b1", &spec).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(std::fs::symlink_metadata(parent.join("b1"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read(outside.join("sentinel.txt")).unwrap(),
            b"untouched"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&outside).unwrap().collect();
        assert_eq!(leftovers.len(), 1);
        // Directory symlinks unlink via `remove_dir` on Windows
        // (`remove_file` fails there); `remove_file` everywhere else.
        #[cfg(unix)]
        std::fs::remove_file(parent.join("b1")).unwrap();
        #[cfg(windows)]
        std::fs::remove_dir(parent.join("b1")).unwrap();
        let taken = dir.path().join("taken");
        std::fs::create_dir_all(taken.join("b1")).unwrap();
        assert!(assemble_bundle_at(&taken, "b1", &spec).is_err());
    }

    /// Launch builder for tests (image pre-resolved; tweak per test).
    fn test_launch(
        runtime: Option<PathBuf>,
        command: Vec<String>,
        timeout: std::time::Duration,
    ) -> ContainerLaunch {
        ContainerLaunch {
            runtime_override: runtime,
            command,
            timeout,
            image: "test:latest".to_string(),
            ..Default::default()
        }
    }

    /// Launched bundles carry the default pids ceiling: a fake
    /// runtime launch writes `pids.limit = 512` into config.json.
    #[cfg(unix)]
    #[tokio::test]
    async fn launched_bundles_carry_default_pids_limit() {
        let dir = runner_core::test_support::TempDir::new("oci-pids").unwrap();
        let parent = bundle_parent(dir.path());
        let shim = shim_script(dir.path(), "rt-pids", "exit 0");
        let mut launched = launch_container(
            &parent,
            &test_launch(
                Some(shim),
                vec!["true".to_string()],
                std::time::Duration::from_secs(10),
            ),
        )
        .await
        .unwrap();
        let config =
            std::fs::read_to_string(parent.join(&launched.id).join("config.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert_eq!(
            json["linux"]["resources"]["pids"]["limit"],
            DEFAULT_CONTAINER_PIDS_MAX
        );
        let _ = launched.child.kill().await;
        let _ = launched.child.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_propagates_shim_exit_codes() {
        let dir = runner_core::test_support::TempDir::new("oci-exit").unwrap();
        let parent = bundle_parent(dir.path());
        for (code, body) in [(0, "exit 0"), (42, "exit 42"), (1, "exit 1")] {
            let shim = shim_script(dir.path(), &format!("rt-{code}"), body);
            let got = execute_container_in(
                &parent,
                test_launch(
                    Some(shim),
                    vec!["true".to_string()],
                    std::time::Duration::from_secs(10),
                ),
            )
            .await
            .unwrap();
            assert_eq!(got, code);
        }
        assert_parent_empty(&parent);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_timeout_escalates_and_cleans() {
        let dir = runner_core::test_support::TempDir::new("oci-timeout").unwrap();
        let parent = bundle_parent(dir.path());
        // Ignores SIGTERM: forces the full ladder (TERM → grace →
        // runtime kill → direct SIGKILL). Management subcommands
        // succeed instantly like a real runtime.
        let shim = shim_script(
            dir.path(),
            "slow-rt",
            "if [ \"$1\" = kill ] || [ \"$1\" = delete ]; then exit 0; fi\ntrap '' TERM; sleep 30",
        );
        let start = std::time::Instant::now();
        let err = execute_container_in(
            &parent,
            test_launch(
                Some(shim),
                vec!["true".to_string()],
                std::time::Duration::from_secs(1),
            ),
        )
        .await
        .unwrap_err();
        let elapsed = start.elapsed();
        assert!(err.contains("timed out"), "{err}");
        // Waited the full timeout (never instant-failed), escalated
        // well before the shim's 30s sleep could elapse (~5s typical).
        assert!(
            elapsed >= std::time::Duration::from_millis(900),
            "{elapsed:?}"
        );
        assert!(elapsed < std::time::Duration::from_secs(15), "{elapsed:?}");
        assert_parent_empty(&parent);
    }

    #[tokio::test]
    async fn execute_missing_runtime_spawns_nothing() {
        let dir = runner_core::test_support::TempDir::new("oci-nospawn").unwrap();
        let marker = dir.path().join("RAN");
        // If any child spawned, this command would create the marker.
        let err = execute_container(test_launch(
            Some(dir.path().join("no-such-runtime")),
            vec!["touch".to_string(), marker.display().to_string()],
            std::time::Duration::from_secs(5),
        ))
        .await
        .unwrap_err();
        assert!(err.contains("not a runnable binary"), "{err}");
        assert!(!marker.exists(), "a child process ran on the host");
    }

    #[tokio::test]
    async fn execute_engine_runtime_defers_and_cleans() {
        let dir = runner_core::test_support::TempDir::new("oci-engine").unwrap();
        let parent = bundle_parent(dir.path());
        let docker = fake_runtime(dir.path(), "docker");
        let err = execute_container_in(
            &parent,
            test_launch(
                Some(docker),
                vec!["true".to_string()],
                std::time::Duration::from_secs(5),
            ),
        )
        .await
        .unwrap_err();
        assert!(err.contains("engine"), "{err}");
        assert_parent_empty(&parent);
    }

    #[test]
    fn machine_container_id_prefixes_valid_names() {
        assert_eq!(machine_container_id("web").unwrap(), "runner-mach-web");
        assert_eq!(
            machine_container_id("a.b_c-9").unwrap(),
            "runner-mach-a.b_c-9"
        );
        for bad in ["", ".", "..", "a/b", "a\\b", "-lead", "has space"] {
            assert!(machine_container_id(bad).is_err(), "name {bad:?} must fail");
        }
    }

    #[test]
    fn persistent_argv_shapes_and_engine_refusal() {
        let runtime = Path::new("/bin/runc");
        let bundle = Path::new("/slot/bundle");
        assert_eq!(
            persistent_run_argv(runtime, bundle, "runner-mach-web").unwrap(),
            vec![
                "/bin/runc",
                "run",
                "--detach",
                "--bundle",
                "/slot/bundle",
                "runner-mach-web"
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
        );
        let argv = persistent_exec_argv(
            runtime,
            "runner-mach-web",
            Some("/workspace/sub"),
            true,
            &["A=b".to_string()],
            &["sh".to_string(), "-c".to_string(), "echo hi".to_string()],
        )
        .unwrap();
        assert_eq!(
            argv,
            vec![
                "/bin/runc",
                "exec",
                "--cwd",
                "/workspace/sub",
                "-t",
                "--env",
                "A=b",
                "runner-mach-web",
                "sh",
                "-c",
                "echo hi",
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
        );
        // Minimal exec omits cwd/tty/env flags.
        let argv =
            persistent_exec_argv(runtime, "id", None, false, &[], &["true".to_string()]).unwrap();
        assert_eq!(
            argv[1..4],
            vec!["exec".to_string(), "id".to_string(), "true".to_string()]
        );
        assert_eq!(
            persistent_pause_argv(runtime, "id").unwrap()[1..],
            vec!["pause".to_string(), "id".to_string()]
        );
        assert_eq!(
            persistent_resume_argv(runtime, "id").unwrap()[1..],
            vec!["resume".to_string(), "id".to_string()]
        );
        assert_eq!(
            persistent_kill_argv(runtime, "id").unwrap()[1..],
            vec!["kill".to_string(), "id".to_string(), "KILL".to_string()]
        );
        assert_eq!(
            persistent_delete_argv(runtime, "id").unwrap()[1..],
            vec![
                "delete".to_string(),
                "--force".to_string(),
                "id".to_string()
            ]
        );
        // Engines refuse fail-closed on every builder.
        for engine in [Path::new("docker"), Path::new("/usr/bin/podman")] {
            assert!(persistent_run_argv(engine, bundle, "id")
                .unwrap_err()
                .contains("engine"));
            assert!(
                persistent_exec_argv(engine, "id", None, false, &[], &["t".to_string()])
                    .unwrap_err()
                    .contains("engine")
            );
            assert!(persistent_pause_argv(engine, "id")
                .unwrap_err()
                .contains("engine"));
            assert!(persistent_resume_argv(engine, "id")
                .unwrap_err()
                .contains("engine"));
            assert!(persistent_kill_argv(engine, "id")
                .unwrap_err()
                .contains("engine"));
            assert!(persistent_delete_argv(engine, "id")
                .unwrap_err()
                .contains("engine"));
        }
        // Bad ids, empty commands, and malformed env refuse.
        assert!(persistent_run_argv(runtime, bundle, "../x").is_err());
        assert!(persistent_pause_argv(runtime, "").is_err());
        assert!(persistent_exec_argv(runtime, "id", None, false, &[], &[]).is_err());
        for bad_env in ["NOEQUALS", "9BAD=x", "HAS SPACE=x", "A=b\nc"] {
            assert!(
                persistent_exec_argv(
                    runtime,
                    "id",
                    None,
                    false,
                    &[bad_env.to_string()],
                    &["t".to_string()]
                )
                .is_err(),
                "env {bad_env:?} must fail"
            );
        }
    }

    /// Recording fake runtime: appends one `---` marker plus one line
    /// per argv element to `<script-dir>/calls`, then runs `tail`.
    #[cfg(unix)]
    fn recording_runtime(dir: &Path, name: &str, tail: &str) -> PathBuf {
        shim_script(
            dir,
            name,
            &format!(
                "LOG=\"$(dirname \"$0\")/calls\"\necho '---' >> \"$LOG\"\nprintf '%s\\n' \"$@\" >> \"$LOG\"\n{tail}"
            ),
        )
    }

    #[cfg(unix)]
    fn recorded_calls(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("calls"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[cfg(unix)]
    fn persistent_spec(dir: &Path) -> PersistentContainerSpec {
        let rootfs = dir.join("rootfs");
        let workspace = dir.join("workspace");
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        PersistentContainerSpec {
            bundle_dir: dir.join("bundle"),
            rootfs_dir: rootfs,
            workspace_host: workspace,
            env: vec!["MACHINE_ENV=1".to_string()],
            entrypoint: vec!["sleep".to_string(), "infinity".to_string()],
            userns_root: None,
            services_enabled: true,
            gpus: Vec::new(),
            strict_devices: false,
            cdi_dirs: None,
            limits: Some((100, 512 * 1024 * 1024)),
            no_network: true,
            cpuset_cpus: None,
            cpuset_mems: None,
            cpu_period_us: None,
            dmem_limit: None,
            memory_reservation_bytes: None,
            memory_swap_bytes: None,
            memory_high_bytes: None,
            memory_swap_max_mb: None,
            memory_oom_group: false,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_writes_bundle_and_runs_detached() {
        let dir = runner_core::test_support::TempDir::new("oci-persist-start").unwrap();
        let runtime = recording_runtime(dir.path(), "runc", "exit 0");
        let spec = persistent_spec(dir.path());
        start_persistent_container(&runtime, "runner-mach-web", &spec)
            .await
            .unwrap();
        let config = std::fs::read_to_string(spec.bundle_dir.join("config.json")).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert_eq!(parsed["process"]["args"][0], "sleep");
        assert_eq!(parsed["process"]["args"][1], "infinity");
        assert_eq!(parsed["root"]["readonly"], false);
        let mounts = parsed["mounts"].as_array().unwrap();
        assert!(mounts
            .iter()
            .any(|mount| mount["destination"] == "/workspace"));
        assert!(mounts.iter().any(|mount| mount["destination"] == "/run"));
        assert_eq!(parsed["linux"]["resources"]["cpu"]["weight"], 100);
        let calls = recorded_calls(dir.path());
        assert_eq!(calls[0], "---");
        assert_eq!(calls[1], "run");
        assert_eq!(calls[2], "--detach");
        assert_eq!(calls[3], "--bundle");
        assert_eq!(calls[5], "runner-mach-web");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_failure_rolls_back_with_delete() {
        let dir = runner_core::test_support::TempDir::new("oci-persist-fail").unwrap();
        let runtime = recording_runtime(dir.path(), "runc", "echo boom >&2\nexit 1");
        let spec = persistent_spec(dir.path());
        let err = start_persistent_container(&runtime, "runner-mach-web", &spec)
            .await
            .unwrap_err();
        assert!(err.contains("start failed"), "{err}");
        assert!(err.contains("boom"), "{err}");
        // Rollback ran `delete --force` after the failed start, and
        // the slot bundle stays on disk for inspection.
        let calls = recorded_calls(dir.path());
        assert!(calls.contains(&"delete".to_string()));
        assert!(calls.contains(&"--force".to_string()));
        assert!(spec.bundle_dir.join("config.json").is_file());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_refuses_engine_runtime_without_side_effects() {
        let dir = runner_core::test_support::TempDir::new("oci-persist-engine").unwrap();
        let docker = fake_runtime(dir.path(), "docker");
        let spec = persistent_spec(dir.path());
        let err = start_persistent_container(&docker, "runner-mach-web", &spec)
            .await
            .unwrap_err();
        assert!(err.contains("engine"), "{err}");
        assert!(!spec.bundle_dir.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_captures_output_exit_code_and_flags() {
        let dir = runner_core::test_support::TempDir::new("oci-persist-exec").unwrap();
        let runtime = recording_runtime(
            dir.path(),
            "runc",
            "echo shim-out\necho shim-err >&2\nexit 3",
        );
        let out = exec_in_persistent_container(
            &runtime,
            "runner-mach-web",
            &["sh".to_string(), "-c".to_string(), "echo hi".to_string()],
            &PersistentExecOptions {
                cwd: Some("/workspace/sub".to_string()),
                tty: true,
                env: vec!["A=b".to_string()],
                timeout: std::time::Duration::from_secs(10),
            },
        )
        .await
        .unwrap();
        assert_eq!(out.code, 3);
        assert!(!out.timed_out);
        assert_eq!(out.stdout, b"shim-out\n");
        assert_eq!(out.stderr, b"shim-err\n");
        let calls = recorded_calls(dir.path());
        assert_eq!(
            calls,
            vec![
                "---",
                "exec",
                "--cwd",
                "/workspace/sub",
                "-t",
                "--env",
                "A=b",
                "runner-mach-web",
                "sh",
                "-c",
                "echo hi",
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_timeout_reports_timed_out() {
        let dir = runner_core::test_support::TempDir::new("oci-persist-timeout").unwrap();
        let runtime = shim_script(dir.path(), "runc", "sleep 30");
        let out = exec_in_persistent_container(
            &runtime,
            "runner-mach-web",
            &["true".to_string()],
            &PersistentExecOptions {
                cwd: None,
                tty: false,
                env: Vec::new(),
                timeout: std::time::Duration::from_secs(1),
            },
        )
        .await
        .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.code, 124);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pause_resume_stop_thread_control_argv() {
        let dir = runner_core::test_support::TempDir::new("oci-persist-ctl").unwrap();
        let runtime = recording_runtime(dir.path(), "runc", "exit 0");
        pause_persistent_container(&runtime, "runner-mach-web")
            .await
            .unwrap();
        resume_persistent_container(&runtime, "runner-mach-web")
            .await
            .unwrap();
        stop_persistent_container(&runtime, "runner-mach-web")
            .await
            .unwrap();
        let calls = recorded_calls(dir.path());
        let verbs: Vec<&str> = calls
            .iter()
            .filter(|line| ["pause", "resume", "kill", "delete"].contains(&line.as_str()))
            .map(String::as_str)
            .collect();
        assert_eq!(verbs, vec!["pause", "resume", "kill", "delete"]);
        assert!(calls.contains(&"KILL".to_string()));
        assert!(calls.contains(&"--force".to_string()));
    }

    #[tokio::test]
    async fn execute_spawn_failure_cleans_bundle() {
        let dir = runner_core::test_support::TempDir::new("oci-spawnfail").unwrap();
        let parent = bundle_parent(dir.path());
        // Runnable bit, unexecutable bytes: passes the probe, fails spawn.
        let garbage = dir.path().join("garbage-rt");
        std::fs::write(&garbage, b"\xff\xfe not a program \x00\x01").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&garbage, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let err = execute_container_in(
            &parent,
            test_launch(
                Some(garbage),
                vec!["true".to_string()],
                std::time::Duration::from_secs(5),
            ),
        )
        .await
        .unwrap_err();
        assert!(err.contains("failed to spawn"), "{err}");
        assert_parent_empty(&parent);
    }

    #[tokio::test]
    async fn guard_teardown_is_idempotent_and_drop_backstops() {
        // Explicit teardown twice: second is a no-op.
        let dir = runner_core::test_support::TempDir::new("oci-guard").unwrap();
        let bundle = dir.path().join("oci-x");
        std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
        let mut guard = OciBundleGuard::new(
            PathBuf::from("/nonexistent/rt"),
            "oci-x".to_string(),
            bundle.clone(),
        );
        guard.teardown().await;
        assert!(!bundle.exists());
        guard.teardown().await;
        // Drop without teardown still scrubs (panic backstop).
        let bundle = dir.path().join("oci-y");
        std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
        drop(OciBundleGuard::new(
            PathBuf::from("/nonexistent/rt"),
            "oci-y".to_string(),
            bundle.clone(),
        ));
        assert!(!bundle.exists());
    }

    #[tokio::test]
    async fn pump_pipe_roundtrips_and_caps_ring() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Small payload: exact roundtrip + exact ring.
        let (mut in_client, in_server) = tokio::io::duplex(4096);
        let (out_server, mut out_client) = tokio::io::duplex(4096);
        let ring: OutputRing = std::sync::Arc::new(std::sync::Mutex::new(Default::default()));
        let pump = tokio::spawn(pump_pipe(in_server, out_server, ring.clone()));
        in_client.write_all(b"hello").await.unwrap();
        drop(in_client);
        pump.await.unwrap();
        let mut got = Vec::new();
        out_client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
        let ring_bytes: Vec<u8> = ring.lock().unwrap().iter().copied().collect();
        assert_eq!(ring_bytes, b"hello");
        // 40KB through a 32KB ring: capped tail only.
        let (mut in_client, in_server) = tokio::io::duplex(65536);
        let (out_server, mut out_client) = tokio::io::duplex(65536);
        let ring: OutputRing = std::sync::Arc::new(std::sync::Mutex::new(Default::default()));
        let pump = tokio::spawn(pump_pipe(in_server, out_server, ring.clone()));
        let big = vec![7u8; 40 * 1024];
        in_client.write_all(&big).await.unwrap();
        drop(in_client);
        pump.await.unwrap();
        let mut got = Vec::new();
        out_client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, big);
        assert_eq!(ring.lock().unwrap().len(), 32 * 1024);
    }

    #[test]
    fn bundle_mounts_reject_home_and_relative() {
        let base = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        // Host paths under /home and /etc fail closed.
        assert!(base
            .clone()
            .with_mount(Path::new("/home/dev/data"), "/data", true)
            .is_err());
        assert!(base
            .clone()
            .with_mount(Path::new("/home/dev/.ssh"), "/secrets", true)
            .is_err());
        assert!(base
            .clone()
            .with_mount(Path::new("/etc/ssl"), "/certs", true)
            .is_err());
        // Container-relative destinations fail closed.
        assert!(base
            .clone()
            .with_mount(Path::new("/opt/data"), "data", true)
            .is_err());
        // Sane bind mounts pass through with options.
        let spec = base
            .with_mount(Path::new("/opt/data"), "/data", true)
            .unwrap();
        let mount = spec
            .mounts
            .iter()
            .find(|m| m.destination == "/data")
            .unwrap();
        assert_eq!(mount.mount_type.as_deref(), Some("bind"));
        assert!(mount.options.contains(&"ro".to_string()));
    }

    #[tokio::test]
    async fn execute_rejects_home_volume_before_setup() {
        let dir = runner_core::test_support::TempDir::new("oci-homevol").unwrap();
        let parent = bundle_parent(dir.path());
        // A /home host source fails closed: no bundle, no spawn. The
        // override passes the probe but is never spawned (portable:
        // no shell needed).
        let volumes = vec![OciVolume {
            source: PathBuf::from("/home/dev/data"),
            destination: "/data".to_string(),
            readonly: true,
        }];
        let runtime = fake_runtime(dir.path(), "vol-rt");
        let launch = ContainerLaunch {
            volumes,
            ..test_launch(
                Some(runtime),
                vec!["true".to_string()],
                std::time::Duration::from_secs(5),
            )
        };
        let err = execute_container_in(&parent, launch).await.unwrap_err();
        assert!(err.contains("/home"), "{err}");
        assert_parent_empty(&parent);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_with_egress_boundary_completes_lifecycle() {
        // Filtering enabled: the guard acquires (canary on CI),
        // rides the lifecycle, and releases — the run succeeds and
        // everything tears down.
        let dir = runner_core::test_support::TempDir::new("oci-egress").unwrap();
        let parent = bundle_parent(dir.path());
        let shim = shim_script(dir.path(), "guard-rt", "exit 0");
        let launch = ContainerLaunch {
            network_egress_filtering: true,
            ..test_launch(
                Some(shim),
                vec!["true".to_string()],
                std::time::Duration::from_secs(10),
            )
        };
        let code = execute_container_in(&parent, launch).await.unwrap();
        assert_eq!(code, 0);
        assert_parent_empty(&parent);
    }

    #[test]
    fn volume_specs_parse_and_reject() {
        // Happy paths.
        let volume = parse_volume_spec("/opt/data:/data").unwrap();
        assert_eq!(volume.source, PathBuf::from("/opt/data"));
        assert_eq!(volume.destination, "/data");
        assert!(!volume.readonly);
        let volume = parse_volume_spec("/opt/data:/data:ro").unwrap();
        assert!(volume.readonly);
        let volume = parse_volume_spec("/opt/data:/data:rw").unwrap();
        assert!(!volume.readonly);
        // Windows drive hosts (pure string logic: runs everywhere).
        let volume = parse_volume_spec("C:\\data:/data:ro").unwrap();
        assert_eq!(volume.source, PathBuf::from("C:\\data"));
        assert_eq!(volume.destination, "/data");
        assert!(volume.readonly);
        // Malformed specs fail closed.
        for bad in [
            "",
            "justahost",
            "/data",
            ":/data",
            "/host:",
            "/host:relative",
            "/host:/data:z",
            "/a:/b:ro:extra",
        ] {
            assert!(parse_volume_spec(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn image_resolves_flag_over_config_or_fails_closed() {
        use runner_core::config::SandboxContainerConfig;
        let blank = SandboxContainerConfig::default();
        // Neither: fail closed naming both sources.
        let err = resolve_container_image(None, &blank).unwrap_err();
        assert!(err.contains("--image"), "{err}");
        assert!(err.contains("default_image"), "{err}");
        // Blank flag falls through to the default.
        let configured = SandboxContainerConfig {
            default_image: Some("ubuntu:24.04".to_string()),
            ..SandboxContainerConfig::default()
        };
        assert_eq!(
            resolve_container_image(None, &configured).unwrap(),
            "ubuntu:24.04"
        );
        assert_eq!(
            resolve_container_image(Some("  "), &configured).unwrap(),
            "ubuntu:24.04"
        );
        // Explicit flag wins.
        assert_eq!(
            resolve_container_image(Some("alpine:3"), &configured).unwrap(),
            "alpine:3"
        );
    }

    #[tokio::test]
    async fn execute_missing_image_fails_before_setup() {
        let dir = runner_core::test_support::TempDir::new("oci-noimage").unwrap();
        let parent = bundle_parent(dir.path());
        let runtime = fake_runtime(dir.path(), "img-rt");
        let launch = ContainerLaunch {
            image: String::new(),
            ..test_launch(
                Some(runtime),
                vec!["true".to_string()],
                std::time::Duration::from_secs(5),
            )
        };
        let err = execute_container_in(&parent, launch).await.unwrap_err();
        assert!(err.contains("--image"), "{err}");
        assert_parent_empty(&parent);
    }

    #[test]
    fn annotations_roundtrip_with_spec() {
        let mut spec = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        spec.annotations
            .insert("org.runner.image".to_string(), "ubuntu:24.04".to_string());
        let json = spec.to_json().unwrap();
        assert_eq!(json["annotations"]["org.runner.image"], "ubuntu:24.04");
        let back: OciBundleSpec = serde_json::from_value(json).unwrap();
        assert_eq!(
            back.annotations.get("org.runner.image").unwrap(),
            "ubuntu:24.04"
        );
        // Absent annotations default empty (old bundles parse).
        let mut spec = OciBundleSpec::new(vec!["x".to_string()], vec![]);
        spec.annotations.clear();
        let json = spec.to_json().unwrap();
        assert!(json.get("annotations").is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_captured_returns_separate_streams() {
        let dir = runner_core::test_support::TempDir::new("oci-capture").unwrap();
        let parent = bundle_parent(dir.path());
        let shim = shim_script(dir.path(), "echo-rt", "echo OUT; echo ERR >&2; exit 3");
        let launch = test_launch(
            Some(shim),
            vec!["true".to_string()],
            std::time::Duration::from_secs(10),
        );
        let out = execute_container_captured_in(&parent, launch)
            .await
            .unwrap();
        assert_eq!(out.code, 3);
        assert_eq!(out.stdout, b"OUT\n");
        assert_eq!(out.stderr, b"ERR\n");
        assert_parent_empty(&parent);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_captured_timeout_reports_without_streams() {
        let dir = runner_core::test_support::TempDir::new("oci-captimeout").unwrap();
        let parent = bundle_parent(dir.path());
        let shim = shim_script(dir.path(), "slow-rt", "sleep 30");
        let launch = test_launch(
            Some(shim),
            vec!["true".to_string()],
            std::time::Duration::from_secs(1),
        );
        let err = execute_container_captured_in(&parent, launch)
            .await
            .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        assert_parent_empty(&parent);
    }

    #[test]
    fn egress_guard_disabled_bypasses() {
        use crate::egress::EgressGuard;
        assert!(EgressGuard::acquire(false).unwrap().is_none());
    }

    // Live acquisition needs no privileges off Windows (canary
    // validation); on Windows it opens a real WFP session.
    #[cfg(not(windows))]
    #[test]
    fn egress_guard_acquire_smoke() {
        use crate::egress::EgressGuard;
        let guard = EgressGuard::acquire(true).unwrap();
        assert!(guard.is_some());
        drop(guard);
    }

    /// A timed-out detached worker's late value drops in the
    /// worker thread when the completion send fails — timed-out
    /// guards (tables/sessions) never leak, and teardown never runs
    /// on the runtime thread.
    #[tokio::test]
    async fn spawn_bounded_drops_late_value_after_timeout() {
        struct DropProbe {
            count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
            dropped_on: std::sync::Arc<std::sync::Mutex<Option<std::thread::ThreadId>>>,
        }
        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                *self.dropped_on.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(std::thread::current().id());
            }
        }
        let runtime = std::thread::current().id();
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let worker = std::sync::Arc::new(std::sync::Mutex::new(None));
        let dropped_on = std::sync::Arc::new(std::sync::Mutex::new(None));
        let worker_id_cell = std::sync::Arc::clone(&worker);
        let dropped_flag = std::sync::Arc::clone(&dropped);
        let dropped_cell = std::sync::Arc::clone(&dropped_on);
        let outcome = spawn_bounded(&sem, std::time::Duration::from_millis(20), move || {
            *worker_id_cell.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(std::thread::current().id());
            std::thread::sleep(std::time::Duration::from_millis(100));
            Ok::<DropProbe, String>(DropProbe {
                count: dropped_flag,
                dropped_on: dropped_cell,
            })
        })
        .await
        .unwrap();
        assert!(
            matches!(outcome, BoundedOutcome::TimedOut),
            "expected timeout verdict"
        );
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 1);
        let worker_id = worker.lock().unwrap_or_else(|e| e.into_inner());
        let dropped_id = dropped_on.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(*dropped_id, *worker_id);
        assert_ne!(*dropped_id, Some(runtime));
    }

    /// Cancelling a handoff future after its worker finished drops
    /// the value in the worker thread — never on the runtime — in
    /// every abandon interleaving (channel coordination, no timing
    /// races: the worker parks inside `f()` until the test cancels
    /// first, then finishes into an already-abandoned handoff).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_bounded_waiting_cancel_drops_off_executor() {
        struct DropProbe {
            dropped_on: std::sync::Arc<std::sync::Mutex<Option<std::thread::ThreadId>>>,
        }
        impl Drop for DropProbe {
            fn drop(&mut self) {
                *self.dropped_on.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(std::thread::current().id());
            }
        }
        let runtime = std::thread::current().id();
        // Leaked deliberately: `tokio::spawn` needs a `'static`
        // future, and the semaphore must outlive the aborted task.
        let sem: &'static std::sync::Arc<tokio::sync::Semaphore> = Box::leak(Box::new(
            std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
        ));
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let dropped_on = std::sync::Arc::new(std::sync::Mutex::new(None));
        let flag = std::sync::Arc::clone(&dropped_on);
        let task = tokio::spawn(spawn_bounded_waiting(
            sem,
            std::time::Duration::from_secs(30),
            "test cancel",
            move || {
                started_tx.send(()).unwrap();
                let _ = release_rx.recv();
                Ok::<DropProbe, String>(DropProbe { dropped_on: flag })
            },
        ));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        task.abort();
        match task.await {
            Err(err) => assert!(err.is_cancelled()),
            Ok(_) => panic!("expected the aborted task to be cancelled"),
        }
        drop(release_tx);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if dropped_on
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_ne!(
            *dropped_on.lock().unwrap_or_else(|e| e.into_inner()),
            Some(runtime)
        );
    }

    /// Dropping the abandon guard (task cancel) marks the
    /// handoff abandoned and wakes the worker WITHOUT touching the
    /// stored value — teardown never runs on the runtime thread.
    #[tokio::test]
    async fn abandon_on_drop_never_touches_value() {
        struct DropProbe {
            dropped_on: std::sync::Arc<std::sync::Mutex<Option<std::thread::ThreadId>>>,
        }
        impl Drop for DropProbe {
            fn drop(&mut self) {
                *self.dropped_on.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(std::thread::current().id());
            }
        }
        let runtime = std::thread::current().id();
        let dropped_on = std::sync::Arc::new(std::sync::Mutex::new(None));
        let probe = DropProbe {
            dropped_on: std::sync::Arc::clone(&dropped_on),
        };
        let shared = std::sync::Arc::new((
            std::sync::Mutex::new(Handoff {
                value: Some(Ok::<DropProbe, String>(probe)),
                abandoned: false,
            }),
            std::sync::Condvar::new(),
        ));
        {
            let guard = AbandonOnDrop {
                shared: Some(std::sync::Arc::clone(&shared)),
            };
            drop(guard);
        }
        let handoff = shared.0.lock().unwrap_or_else(|e| e.into_inner());
        assert!(handoff.abandoned);
        assert!(
            handoff.value.is_some(),
            "abandon must not consume the stored value"
        );
        drop(handoff);
        let worker_cell = std::sync::Arc::clone(&shared);
        std::thread::spawn(move || {
            let mut handoff = worker_cell.0.lock().unwrap_or_else(|e| e.into_inner());
            drop(handoff.value.take());
        })
        .join()
        .unwrap();
        assert_ne!(
            *dropped_on.lock().unwrap_or_else(|e| e.into_inner()),
            Some(runtime)
        );
    }

    /// Post-store abandonment drops the value in the worker
    /// thread with the permit still held: poll once with a
    /// `Notify`-backed waker, wait for the store signal (the ready
    /// send strictly follows the store — zero sleeps), then drop
    /// the future on the runtime thread.
    #[tokio::test]
    async fn drive_handoff_post_store_abandon_drops_in_worker() {
        use std::future::Future as _;
        use std::task::{Context, Poll, Wake, Waker};
        struct NotifyWake(std::sync::Arc<tokio::sync::Notify>);
        impl Wake for NotifyWake {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.notify_one();
            }
        }
        struct DropProbe {
            sem: std::sync::Arc<tokio::sync::Semaphore>,
            dropped_on: std::sync::Arc<std::sync::Mutex<Option<std::thread::ThreadId>>>,
            permits_during_drop: std::sync::Arc<std::sync::Mutex<Option<usize>>>,
        }
        impl Drop for DropProbe {
            fn drop(&mut self) {
                *self
                    .permits_during_drop
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(self.sem.available_permits());
                *self.dropped_on.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(std::thread::current().id());
            }
        }
        let runtime = std::thread::current().id();
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let worker = std::sync::Arc::new(std::sync::Mutex::new(None));
        let dropped_on = std::sync::Arc::new(std::sync::Mutex::new(None));
        let permits = std::sync::Arc::new(std::sync::Mutex::new(None));
        let worker_cell = std::sync::Arc::clone(&worker);
        let sem_cell = std::sync::Arc::clone(&sem);
        let drop_cell = std::sync::Arc::clone(&dropped_on);
        let permits_cell = std::sync::Arc::clone(&permits);
        let permit = sem.clone().acquire_owned().await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut fut = Box::pin(drive_handoff_worker(
            permit,
            "runner-post-store-test",
            "test post-store",
            deadline,
            move || {
                *worker_cell.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(std::thread::current().id());
                Ok::<DropProbe, String>(DropProbe {
                    sem: sem_cell,
                    dropped_on: drop_cell,
                    permits_during_drop: permits_cell,
                })
            },
        ));
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let waker = Waker::from(std::sync::Arc::new(NotifyWake(std::sync::Arc::clone(
            &notify,
        ))));
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        tokio::time::timeout(std::time::Duration::from_secs(5), notify.notified())
            .await
            .unwrap();
        drop(fut);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let dropped = dropped_on
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some();
                let counted = permits.lock().unwrap_or_else(|e| e.into_inner()).is_some();
                if dropped && counted {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let worker_id = *worker.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            *dropped_on.lock().unwrap_or_else(|e| e.into_inner()),
            worker_id
        );
        assert_ne!(worker_id, Some(runtime));
        assert_eq!(*permits.lock().unwrap_or_else(|e| e.into_inner()), Some(0));
        await_permits(&sem, 1).await;
    }

    /// Aborting a pending egress acquisition is prompt and clean:
    /// no hang, no leaked worker, permits fully recover.
    #[tokio::test]
    async fn egress_acquire_abort_is_prompt_and_clean() {
        let task = tokio::spawn(acquire_egress_bounded(
            true,
            std::time::Duration::from_secs(30),
            || {
                std::thread::sleep(std::time::Duration::from_millis(300));
                Ok(None)
            },
        ));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        task.abort();
        match task.await {
            Err(err) => assert!(err.is_cancelled()),
            Ok(_) => panic!("expected the aborted task to be cancelled"),
        }
        await_permits(&EGRESS_ACQUIRE_SEMAPHORE, 4).await;
    }

    /// Disabled egress acquisition spawns nothing: the closure
    /// never runs (a poison flag would trip within milliseconds).
    #[tokio::test]
    async fn egress_acquire_disabled_spawns_nothing() {
        let spawned = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&spawned);
        let out = acquire_egress_bounded(false, std::time::Duration::from_millis(10), move || {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        })
        .await
        .unwrap();
        assert!(out.is_none());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!spawned.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Slow acquisition never pins the executor: a concurrent task
    /// completes while the detached worker still sleeps (default
    /// current-thread runtime — a direct blocking call would stall
    /// the only worker past the timeout).
    #[tokio::test]
    async fn egress_acquire_slow_never_blocks_executor() {
        // `join!` polls the slow acquisition first: offloaded it
        // pends while the 20ms task completes; a direct blocking
        // call would stall the only worker past the 100ms timeout.
        let (slow_out, quick_out) = tokio::join!(
            acquire_egress_bounded(true, std::time::Duration::from_secs(5), || {
                std::thread::sleep(std::time::Duration::from_secs(1));
                Ok(None)
            }),
            tokio::time::timeout(std::time::Duration::from_millis(100), async {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                42u32
            })
        );
        assert!(slow_out.unwrap().is_none());
        assert_eq!(quick_out.unwrap(), 42);
    }

    /// Hung acquisition fails bounded: a never-returning worker
    /// surfaces a timeout error, never a hang.
    #[tokio::test]
    async fn egress_acquire_times_out_bounded() {
        let err = acquire_egress_bounded(true, std::time::Duration::from_millis(50), || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            Ok(None)
        })
        .await
        .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
    }

    /// Healthy bursts queue instead of refusing: 8 concurrent
    /// acquisitions against the cap-4 semaphore all succeed (a
    /// fail-fast acquire would reject containers 5-8 as
    /// "saturated"), and every permit returns.
    #[tokio::test]
    async fn egress_acquire_burst_queues_without_refusing() {
        let mut tasks = Vec::new();
        for _ in 0..8 {
            tasks.push(tokio::spawn(acquire_egress_bounded(
                true,
                std::time::Duration::from_secs(5),
                || {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    Ok(None)
                },
            )));
        }
        for task in tasks {
            assert!(task.await.unwrap().unwrap().is_none());
        }
        await_permits(&EGRESS_ACQUIRE_SEMAPHORE, 4).await;
    }

    /// Slow discovery never pins the executor: `join!` polls
    /// the 1s discovery first — offloaded it pends while the 20ms
    /// task completes; inline discovery would stall the only
    /// worker past the 100ms timeout.
    #[tokio::test]
    async fn discovery_slow_never_blocks_executor() {
        let _disc_lock = DISCOVERY_TEST_MUTEX.lock().await;
        let (slow_out, quick_out) = tokio::join!(
            discover_volume_plans_bounded(std::time::Duration::from_secs(5), || {
                std::thread::sleep(std::time::Duration::from_secs(1));
                Vec::new()
            }),
            tokio::time::timeout(std::time::Duration::from_millis(100), async {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                42u32
            })
        );
        assert!(slow_out.unwrap().is_empty());
        assert_eq!(quick_out.unwrap(), 42);
    }

    /// Hung discovery fails bounded: a never-returning worker
    /// surfaces budget exhaustion, never a hang.
    #[tokio::test]
    async fn discovery_times_out_bounded() {
        let _disc_lock = DISCOVERY_TEST_MUTEX.lock().await;
        let err = discover_volume_plans_bounded(std::time::Duration::from_millis(50), || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            Vec::new()
        })
        .await
        .unwrap_err();
        assert!(err.contains("budget exhausted"), "{err}");
    }

    /// An exhausted budget fails before any discovery, admission,
    /// or spawn: validation never runs.
    #[tokio::test]
    async fn volumes_exhausted_budget_fails_before_discovery() {
        use std::path::PathBuf;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let err = validate_volumes_with(
            &tracker,
            &sem,
            std::time::Duration::ZERO,
            vec![OciVolume {
                source: PathBuf::from("/opt/data"),
                destination: "/data".to_string(),
                readonly: true,
            }],
            |_, _| unreachable!("exhausted budget must fail before validation"),
        )
        .await
        .unwrap_err();
        assert!(err.contains("budget exhausted"), "{err}");
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT);
    }

    /// Discovery waiting shares the caller's single budget: with
    /// discovery stalled 400ms of a 500ms budget, validation runs
    /// on the ~100ms leftover and the whole call resolves by the
    /// deadline — never discovery time plus a full budget.
    #[tokio::test]
    async fn volumes_discovery_wait_shares_launch_budget() {
        use std::path::PathBuf;
        let _disc_lock = DISCOVERY_TEST_MUTEX.lock().await;
        // Exhaust discovery permits for 400ms, then release.
        let held = DISCOVERY_SEMAPHORE
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            drop(held);
        });
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let start = std::time::Instant::now();
        let err = validate_volumes_with(
            &tracker,
            &sem,
            std::time::Duration::from_millis(500),
            vec![OciVolume {
                source: PathBuf::from("/opt/data"),
                destination: "/data".to_string(),
                readonly: true,
            }],
            |volume, _| {
                std::thread::sleep(std::time::Duration::from_secs(5));
                Ok(OciMount {
                    destination: volume.destination.clone(),
                    mount_type: None,
                    source: Some(volume.source.display().to_string()),
                    options: Vec::new(),
                })
            },
        )
        .await
        .unwrap_err();
        // The hang verdict proves validation ran (on the leftover);
        // the elapsed bounds prove discovery time counted.
        assert!(err.contains("timed out"), "{err}");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(350)
                && elapsed < std::time::Duration::from_millis(750),
            "elapsed out of band: {elapsed:?}"
        );
    }

    /// A stalled validation fails closed at the timeout instead of
    /// pinning an executor worker: the verdict lands in ~timeout
    /// while the blocking thread still sleeps, and a concurrent
    /// async task completes unimpeded meanwhile.
    #[tokio::test]
    async fn bounded_validation_times_out_without_pinning_executor() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let start = std::time::Instant::now();
        let (slow, fast) = tokio::join!(
            run_validation_bounded(&sem, std::time::Duration::from_millis(10), || {
                std::thread::sleep(std::time::Duration::from_secs(5));
                Ok::<(), String>(())
            }),
            async { 42 }
        );
        assert_eq!(fast, 42);
        let err = slow.unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        // Generous margins both ways: verdict in ~10ms, sleep is 5s.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "executor pinned: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn bounded_validation_passes_through_ok_and_rejection() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        // Fast closures pass through untouched.
        let ok = run_validation_bounded(&sem, std::time::Duration::from_secs(5), || {
            Ok::<u32, String>(7)
        })
        .await
        .unwrap();
        assert_eq!(ok, 7);
        // Validation rejections (not timeouts) pass through verbatim.
        let err = run_validation_bounded(&sem, std::time::Duration::from_secs(5), || {
            Err::<u32, String>("bad volume".to_string())
        })
        .await
        .unwrap_err();
        assert_eq!(err, "bad volume");
    }

    /// Saturation fails closed immediately: two timed-out stalled
    /// validations hold their permits, so a third call refuses
    /// without spawning instead of accumulating threads.
    #[tokio::test]
    async fn bounded_validation_saturation_fails_immediately() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(2));
        for _ in 0..2 {
            let err = run_validation_bounded(&sem, std::time::Duration::from_millis(10), || {
                std::thread::sleep(std::time::Duration::from_secs(5));
                Ok::<(), String>(())
            })
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        // Both permits still held by the sleeping threads: the third
        // call must refuse at once, not spawn and time out.
        let start = std::time::Instant::now();
        let err = run_validation_bounded(&sem, std::time::Duration::from_secs(5), || {
            Ok::<(), String>(())
        })
        .await
        .unwrap_err();
        assert!(err.contains("saturated"), "{err}");
        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "saturation was not immediate: {:?}",
            start.elapsed()
        );
    }

    /// A timed-out validation never blocks runtime shutdown: the
    /// stalled closure lives on a detached OS thread (not Tokio's
    /// blocking pool), so dropping the runtime returns at once.
    #[test]
    fn bounded_validation_never_blocks_runtime_shutdown() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let err = rt
            .block_on(run_validation_bounded(
                &sem,
                std::time::Duration::from_millis(10),
                || {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            ))
            .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        let start = std::time::Instant::now();
        drop(rt);
        assert!(
            start.elapsed() < std::time::Duration::from_millis(200),
            "runtime drop blocked: {:?}",
            start.elapsed()
        );
    }

    /// Merged admissions scope trie matches to owning plans: a
    /// single pure-trie stall on `/vol_a/dead` (zero domain
    /// charges) never inflates the healthy sibling domain `/vol_b`
    /// or the unrelated parent `/vol_c` — a second `[B, D]` guard
    /// admits immediately — while `/vol_a` itself still waits on
    /// its own match (no over-correction). Fully synchronous: no
    /// threads, no permits, no timing.
    #[tokio::test]
    async fn merged_admission_scopes_trie_matches_per_plan() {
        use std::path::Path;
        let mounts = vec![
            SystemMount {
                mountpoint: "/vol_a".to_string(),
                fstype: "ext4".to_string(),
            },
            SystemMount {
                mountpoint: "/vol_b".to_string(),
                fstype: "ext4".to_string(),
            },
            SystemMount {
                mountpoint: "/vol_c".to_string(),
                fstype: "ext4".to_string(),
            },
            SystemMount {
                mountpoint: "/vol_c/ram".to_string(),
                fstype: "tmpfs".to_string(),
            },
        ];
        let tracker = std::sync::Arc::new(KeyTracker::default());
        {
            let mut stalled = tracker.stalled.lock().unwrap_or_else(|e| e.into_inner());
            stalled
                .trie
                .insert(&StalledPath::of(Path::new("/vol_a/dead")));
        }
        let plan_a = AdmissionPlan::for_anchored(Path::new("/vol_a/dead/y"), &mounts);
        let plan_b = AdmissionPlan::for_anchored(Path::new("/vol_b/ok"), &mounts);
        let plan_d = AdmissionPlan::for_anchored(Path::new("/vol_c/ram/input"), &mounts);
        assert_eq!(plan_a.domains, vec!["/vol_a".to_string()]);
        assert_eq!(plan_b.domains, vec!["/vol_b".to_string()]);
        assert_eq!(plan_d.parent_mounts, vec!["/vol_c".to_string()]);
        let far = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let near = std::time::Instant::now() + std::time::Duration::from_millis(200);
        // Sibling keys held once by a stall-free guard...
        let guard1 = tracker.admit(&[plan_b, plan_d], far).await.unwrap();
        // ...then a merged set carrying the stalled plan still
        // admits immediately: A's match binds only A's keys (a
        // global max would park B and `/vol_c` past `near`).
        let plans_all = [
            plan_a,
            AdmissionPlan::for_anchored(Path::new("/vol_b/ok"), &mounts),
            AdmissionPlan::for_anchored(Path::new("/vol_c/ram/input"), &mounts),
        ];
        let guard2 = tracker.admit(&plans_all, near).await.unwrap();
        // `/vol_a` still waits on its OWN match (1 active + 1
        // matched): scoping never leaks headroom onto the stalled
        // path itself.
        let plan_a2 = AdmissionPlan::for_anchored(Path::new("/vol_a/dead/y"), &mounts);
        let err = tracker
            .admit(std::slice::from_ref(&plan_a2), near)
            .await
            .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        guard2.release();
        guard1.release();
        assert!(tracker
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty());
    }

    /// Unix literal backslashes never become separators or
    /// climbs: `/mnt/share/..\..\..\..` splits with the backslash
    /// run intact as one filename (matching `Path::components`),
    /// binds its domain under `/mnt/share`, and two stalled
    /// workers on it leave `/`, `/opt/data`, and `/mnt/cache`
    /// admitting cleanly — root is never quarantined. Windows
    /// mode still splits the run into climbs (documented mode
    /// split).
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_literal_backslashes_stay_inert() {
        use std::path::Path;
        let literal = "/mnt/share/..\\..\\..\\..";
        let (prefix, parts) = split_key_parts_with(Path::new(literal), false, false, false);
        assert!(matches!(prefix, KeyPrefix::Root));
        assert_eq!(
            parts,
            vec![
                "mnt".to_string(),
                "share".to_string(),
                "..\\..\\..\\..".to_string()
            ]
        );
        let (w_prefix, w_parts) = split_key_parts_with(Path::new(literal), true, true, false);
        assert!(matches!(w_prefix, KeyPrefix::Root));
        assert!(w_parts.iter().any(|p| p == ".."), "{w_parts:?}");
        let plan = AdmissionPlan::for_anchored(Path::new(literal), &[]);
        assert_eq!(plan.domains, vec!["/mnt/share".to_string()]);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        for _ in 0..MAX_STALLED_PER_KEY {
            let err = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(Path::new(literal));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        for healthy in ["/", "/opt/data", "/mnt/cache"] {
            let probe = AdmissionPlan::for_anchored(Path::new(healthy), &[]);
            let ok = run_keyed_validation_bounded(
                &tracker,
                &probe,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42, "{healthy}");
        }
    }

    /// Verbatim local-drive spellings key as Drive, identically to
    /// the bare drive form on either host flag — never as UNC
    /// `//?/...` — sharing one domain while other drives stay
    /// isolated.
    #[test]
    fn verbatim_drive_spellings_key_as_drive() {
        use std::path::Path;
        for windows_host in [false, true] {
            let bare = split_key_parts_with(
                Path::new("C:\\mnt\\dead\\x"),
                windows_host,
                windows_host,
                false,
            );
            assert!(matches!(bare.0, KeyPrefix::Drive('c')), "{bare:?}");
            assert_eq!(
                split_key_parts_with(
                    Path::new("\\\\?\\C:\\mnt\\dead\\x"),
                    windows_host,
                    windows_host,
                    false
                ),
                bare
            );
            assert_eq!(
                split_key_parts_with(
                    Path::new("//?/C:/mnt/dead/x"),
                    windows_host,
                    windows_host,
                    false
                ),
                bare
            );
            let plan = AdmissionPlan::for_anchored(Path::new("\\\\?\\C:\\mnt\\dead\\x"), &[]);
            assert_eq!(plan.domains, vec!["c:/mnt".to_string()]);
            // Sibling drive scope stays isolated from a stall.
            let mut trie = StalledTrie::default();
            let stalled = StalledPath::of(Path::new("\\\\?\\C:\\mnt\\dead\\x"));
            trie.insert(&stalled);
            trie.insert(&stalled);
            let (prefix, parts) = split_key_parts_with(
                Path::new("\\\\?\\C:\\scratch\\data"),
                windows_host,
                windows_host,
                false,
            );
            assert!(trie.check(&prefix, &parts, true).blame.is_none());
        }
    }

    /// Explicit case rules pin both behaviors on every host:
    /// `(backslash_sep=false, case_insensitive=true)` coalesces
    /// `/Volumes/Offline/x` with `/volumes/offline/x` across keys
    /// and domains (the macOS-insensitive rule), while
    /// `(false, false)` keeps `/mnt/Data/x` distinct (the Unix
    /// rule) — no host dependence either way.
    #[test]
    fn explicit_case_rules_coalesce_and_isolate() {
        use std::path::Path;
        let (up, uparts) =
            split_key_parts_with(Path::new("/Volumes/Offline/x"), false, true, false);
        let (low, lparts) =
            split_key_parts_with(Path::new("/volumes/offline/x"), false, true, false);
        assert!(matches!(up, KeyPrefix::Root) && matches!(low, KeyPrefix::Root));
        assert_eq!(uparts, lparts);
        let up_plan = AdmissionPlan::for_anchored_with(
            Path::new("/Volumes/Offline/x"),
            std::sync::Arc::from([]),
            false,
            true,
            false,
        );
        let low_plan = AdmissionPlan::for_anchored_with(
            Path::new("/volumes/offline/x"),
            std::sync::Arc::from([]),
            false,
            true,
            false,
        );
        assert_eq!(up_plan.domains, low_plan.domains);
        assert_eq!(up_plan.domains, vec!["/volumes/offline".to_string()]);
        let (_, sparts) = split_key_parts_with(Path::new("/mnt/Data/x"), false, false, false);
        assert_eq!(
            sparts,
            vec!["mnt".to_string(), "Data".to_string(), "x".to_string()]
        );
        let splan = AdmissionPlan::for_anchored_with(
            Path::new("/mnt/Data/x"),
            std::sync::Arc::from([]),
            false,
            false,
            false,
        );
        assert_eq!(splan.domains, vec!["/mnt/Data".to_string()]);
    }

    /// Breadcrumb coalescing follows the host rule: `StalledPath`
    /// spellings merge on case-insensitive hosts and stay distinct
    /// elsewhere — deterministic per host, meaningful both ways.
    #[test]
    fn breadcrumb_case_follows_host_rule() {
        use std::path::Path;
        let upper = StalledPath::of(Path::new("/Volumes/Offline/x"));
        let lower = StalledPath::of(Path::new("/volumes/offline/x"));
        if host_case_insensitive() {
            assert_eq!(upper, lower);
        } else {
            assert_ne!(upper, lower);
        }
    }

    /// Key splitting folds full Unicode, not ASCII-only: the
    /// Kelvin sign coalesces with `k` (drive and UNC branches),
    /// dotted capitals expand per Unicode special-casing, and
    /// plain all-caps ASCII coalesces as before — adversarial
    /// case variants share one key on either host flag.
    #[test]
    fn unicode_case_variants_coalesce_keys() {
        use std::path::Path;
        for windows_host in [false, true] {
            // Kelvin sign (U+212A) lowercases to ASCII `k`.
            assert_eq!(
                split_key_parts_with(
                    Path::new("C:\\\u{212a}ab\\x"),
                    windows_host,
                    windows_host,
                    false
                ),
                split_key_parts_with(Path::new("C:\\kab\\x"), windows_host, windows_host, false),
            );
            let (prefix, parts) =
                split_key_parts_with(Path::new("C:\\KAB\\x"), windows_host, windows_host, false);
            assert!(matches!(prefix, KeyPrefix::Drive('c')), "{prefix:?}");
            assert_eq!(parts, vec!["kab".to_string(), "x".to_string()]);
            // Dotted capital I (U+0130) expands to `i` + U+0307.
            let (_, dotted) = split_key_parts_with(
                Path::new("C:\\W\u{130}NDOWS\\x"),
                windows_host,
                windows_host,
                false,
            );
            assert_eq!(dotted, vec!["wi\u{307}ndows".to_string(), "x".to_string()]);
            // UNC branch folds on either host flag too.
            assert_eq!(
                split_key_parts_with(
                    Path::new("//\u{212a}erver/share"),
                    windows_host,
                    windows_host,
                    false
                ),
                split_key_parts_with(
                    Path::new("//kerver/share"),
                    windows_host,
                    windows_host,
                    false
                ),
            );
        }
    }

    /// Sigma-family case equivalence: `Σ`, `σ`, and `ς` coalesce
    /// (plus multi-char `Ασ` vs `Ας`), `µ`↔`μ` and `ſ`↔`s` merge,
    /// while `ß`↔`ẞ` stay distinct from `ss` and dotless `ı` from
    /// `i` — on either host flag, since drive semantics travel
    /// with the spelling.
    #[test]
    fn sigma_family_coalesces_without_conflating() {
        use std::path::Path;
        for windows_host in [false, true] {
            let sigma =
                split_key_parts_with(Path::new("C:\\σ\\x"), windows_host, windows_host, false);
            let final_ =
                split_key_parts_with(Path::new("C:\\ς\\x"), windows_host, windows_host, false);
            let capital =
                split_key_parts_with(Path::new("C:\\Σ\\x"), windows_host, windows_host, false);
            assert_eq!(sigma, final_);
            assert_eq!(sigma, capital);
            assert!(matches!(sigma.0, KeyPrefix::Drive('c')), "{sigma:?}");
            assert_eq!(sigma.1, vec!["\u{3c3}".to_string(), "x".to_string()]);
            assert_eq!(
                split_key_parts_with(Path::new("C:\\Ασ\\x"), windows_host, windows_host, false),
                split_key_parts_with(Path::new("C:\\Ας\\x"), windows_host, windows_host, false),
            );
            assert_eq!(
                split_key_parts_with(Path::new("C:\\µ\\x"), windows_host, windows_host, false),
                split_key_parts_with(Path::new("C:\\μ\\x"), windows_host, windows_host, false),
            );
            assert_eq!(
                split_key_parts_with(Path::new("C:\\ſ\\x"), windows_host, windows_host, false),
                split_key_parts_with(Path::new("C:\\s\\x"), windows_host, windows_host, false),
            );
            assert_eq!(
                split_key_parts_with(Path::new("C:\\ẞ\\x"), windows_host, windows_host, false),
                split_key_parts_with(Path::new("C:\\ß\\x"), windows_host, windows_host, false),
            );
            assert_ne!(
                split_key_parts_with(Path::new("C:\\ß\\x"), windows_host, windows_host, false),
                split_key_parts_with(Path::new("C:\\ss\\x"), windows_host, windows_host, false),
            );
            // NTFS $UpCase: dotless ı coalesces with i/I on drive
            // spellings in both host modes ...
            assert_eq!(
                split_key_parts_with(Path::new("C:\\ı\\x"), windows_host, windows_host, false),
                split_key_parts_with(Path::new("C:\\i\\x"), windows_host, windows_host, false),
            );
            assert_eq!(
                split_key_parts_with(Path::new("C:\\ı\\x"), windows_host, windows_host, false),
                split_key_parts_with(Path::new("C:\\I\\x"), windows_host, windows_host, false),
            );
            // ... while APFS POSIX keeps ı distinct in both modes.
            assert_ne!(
                split_key_parts_with(Path::new("/Volumes/ı/x"), false, windows_host, false),
                split_key_parts_with(Path::new("/Volumes/i/x"), false, windows_host, false),
            );
            // Simple-uppercase pairs coalesce on NTFS spellings ...
            assert_eq!(
                split_key_parts_with(Path::new("C:\\ϐ\\x"), windows_host, windows_host, false),
                split_key_parts_with(Path::new("C:\\β\\x"), windows_host, windows_host, false),
            );
            assert_eq!(
                split_key_parts_with(Path::new("C:\\ẛ\\x"), windows_host, windows_host, false),
                split_key_parts_with(Path::new("C:\\ṡ\\x"), windows_host, windows_host, false),
            );
            assert_eq!(
                split_key_parts_with(
                    Path::new("C:\\\u{1c80}\\x"),
                    windows_host,
                    windows_host,
                    false
                ),
                split_key_parts_with(Path::new("C:\\в\\x"), windows_host, windows_host, false),
            );
            // ... but stay distinct on POSIX spellings.
            assert_ne!(
                split_key_parts_with(Path::new("/mnt/ϐ/x"), false, windows_host, false),
                split_key_parts_with(Path::new("/mnt/β/x"), false, windows_host, false),
            );
        }
    }

    /// Win32 trailing dots/spaces coalesce on non-verbatim
    /// spellings (drive, UNC, collapsed): all five `offline`
    /// variants key identically, verbatim keeps them distinct,
    /// and POSIX never trims.
    #[test]
    fn win32_trailing_dots_spaces_coalesce() {
        use std::path::Path;
        let plain = split_key_parts_with(Path::new("C:\\offline"), true, true, false);
        for variant in [
            "C:\\offline.",
            "C:\\offline..",
            "C:\\offline ",
            "C:\\offline. . ",
        ] {
            assert_eq!(
                split_key_parts_with(Path::new(variant), true, true, false),
                plain,
                "{variant}"
            );
        }
        assert_eq!(plain.1, vec!["offline".to_string()]);
        // Mapped UNC trims too.
        assert_eq!(
            split_key_parts_with(Path::new("\\\\srv\\share\\offline."), true, true, false),
            split_key_parts_with(Path::new("\\\\srv\\share\\offline"), true, true, false),
        );
        // Collapse keeps the trim: `C:\sub\..\offline.\x`.
        let mounts: std::sync::Arc<[SystemMount]> = std::sync::Arc::from([]);
        let collapsed = AdmissionPlan::for_anchored_with(
            Path::new("C:\\sub\\..\\offline.\\x"),
            std::sync::Arc::clone(&mounts),
            true,
            true,
            false,
        );
        let direct = AdmissionPlan::for_anchored_with(
            Path::new("C:\\offline\\x"),
            mounts,
            true,
            true,
            false,
        );
        assert_eq!(collapsed.parts, direct.parts);
        // Verbatim preserves trailing dots/spaces distinctly.
        assert_ne!(
            split_key_parts_with(Path::new("\\\\?\\C:\\offline."), true, true, false),
            split_key_parts_with(Path::new("\\\\?\\C:\\offline"), true, true, false),
        );
        // POSIX never trims.
        assert_ne!(
            split_key_parts_with(Path::new("/mnt/offline."), false, false, false),
            split_key_parts_with(Path::new("/mnt/offline"), false, false, false),
        );
        // Degenerate segments never vanish; leading dots untouched.
        assert_eq!(
            split_key_parts_with(Path::new("C:\\...\\x"), true, true, false).1,
            vec!["...".to_string(), "x".to_string()]
        );
        assert_eq!(
            split_key_parts_with(Path::new("C:\\.git\\x"), true, true, false).1,
            vec![".git".to_string(), "x".to_string()]
        );
    }

    /// Cross-spelling quarantine: 2 timeouts on `C:\σ\x` refuse
    /// `C:\ς\x` stalled-fast (pre-spawn, zero permits consumed) —
    /// adversarial case variants share one fault domain.
    #[tokio::test]
    async fn sigma_spellings_share_one_stall_domain() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let hung = AdmissionPlan::for_anchored(Path::new("C:\\σ\\x"), &[]);
        for _ in 0..MAX_STALLED_PER_KEY {
            let err = run_keyed_validation_bounded(
                &tracker,
                &hung,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(Path::new("C:\\σ\\x"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let alias = AdmissionPlan::for_anchored(Path::new("C:\\ς\\x"), &[]);
        let err = run_keyed_validation_bounded(
            &tracker,
            &alias,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
    }

    /// NTFS dotless-ı quarantine: 2 timeouts on `C:\I\x` refuse
    /// `C:\ı\x` stalled-fast (pre-spawn, zero permits wasted).
    #[tokio::test]
    async fn dotless_i_spellings_share_one_stall_domain() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let hung = AdmissionPlan::for_anchored(Path::new("C:\\I\\x"), &[]);
        for _ in 0..MAX_STALLED_PER_KEY {
            let err = run_keyed_validation_bounded(
                &tracker,
                &hung,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(Path::new("C:\\I\\x"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let alias = AdmissionPlan::for_anchored(Path::new("C:\\ı\\x"), &[]);
        let err = run_keyed_validation_bounded(
            &tracker,
            &alias,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
    }

    /// Win32 trailing-dot quarantine: 2 timeouts on `C:\offline\x`
    /// refuse `C:\offline.\x` stalled-fast (pre-spawn, zero
    /// permits wasted).
    #[tokio::test]
    async fn trailing_dot_spellings_share_one_stall_domain() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let hung = AdmissionPlan::for_anchored(Path::new("C:\\offline\\x"), &[]);
        for _ in 0..MAX_STALLED_PER_KEY {
            let err = run_keyed_validation_bounded(
                &tracker,
                &hung,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(Path::new("C:\\offline\\x"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let alias = AdmissionPlan::for_anchored(Path::new("C:\\offline.\\x"), &[]);
        let err = run_keyed_validation_bounded(
            &tracker,
            &alias,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
    }

    /// macOS APFS canonical equivalence: NFC/NFD spellings
    /// coalesce across keys and domains under explicit
    /// `canon_unicode` (both case modes), spanning precomposed
    /// latin, multi-level accents, Hangul syllables, and reordered
    /// combining marks — while NFKD-only pairs stay distinct.
    /// Host-independent: pure spelling logic.
    #[test]
    fn macos_nfd_coalescence_with_nfkd_boundary() {
        use std::path::Path;
        for case_insensitive in [false, true] {
            // NFC vs NFD café.
            let nfc = split_key_parts_with(
                Path::new("/Volumes/Caf\u{e9}/data"),
                false,
                case_insensitive,
                true,
            );
            let nfd = split_key_parts_with(
                Path::new("/Volumes/Cafe\u{301}/data"),
                false,
                case_insensitive,
                true,
            );
            assert_eq!(nfc, nfd);
            let nfc_plan = AdmissionPlan::for_anchored_with(
                Path::new("/Volumes/Caf\u{e9}/data"),
                std::sync::Arc::from([]),
                false,
                case_insensitive,
                true,
            );
            let nfd_plan = AdmissionPlan::for_anchored_with(
                Path::new("/Volumes/Cafe\u{301}/data"),
                std::sync::Arc::from([]),
                false,
                case_insensitive,
                true,
            );
            assert_eq!(nfc_plan.domains, nfd_plan.domains);
            // Multi-level accent, Hangul, reordered marks.
            assert_eq!(
                split_key_parts_with(Path::new("/x/\u{1ec7}/y"), false, case_insensitive, true),
                split_key_parts_with(
                    Path::new("/x/e\u{323}\u{302}/y"),
                    false,
                    case_insensitive,
                    true
                ),
            );
            assert_eq!(
                split_key_parts_with(Path::new("/x/\u{ac00}/y"), false, case_insensitive, true),
                split_key_parts_with(
                    Path::new("/x/\u{1100}\u{1161}/y"),
                    false,
                    case_insensitive,
                    true
                ),
            );
            assert_eq!(
                split_key_parts_with(
                    Path::new("/x/e\u{301}\u{327}/y"),
                    false,
                    case_insensitive,
                    true
                ),
                split_key_parts_with(
                    Path::new("/x/e\u{327}\u{301}/y"),
                    false,
                    case_insensitive,
                    true
                ),
            );
            // NFKD-only pairs never conflate.
            assert_ne!(
                split_key_parts_with(Path::new("/x/\u{fb01}/y"), false, case_insensitive, true),
                split_key_parts_with(Path::new("/x/fi/y"), false, case_insensitive, true),
            );
            assert_ne!(
                split_key_parts_with(Path::new("/x/\u{b2}/y"), false, case_insensitive, true),
                split_key_parts_with(Path::new("/x/2/y"), false, case_insensitive, true),
            );
        }
        // Linux/Windows keep NFC and NFD distinct.
        assert_ne!(
            split_key_parts_with(Path::new("/Volumes/Caf\u{e9}/x"), false, false, false),
            split_key_parts_with(Path::new("/Volumes/Cafe\u{301}/x"), false, false, false),
        );
        assert_ne!(
            split_key_parts_with(Path::new("C:\\Caf\u{e9}\\x"), true, true, false),
            split_key_parts_with(Path::new("C:\\Cafe\u{301}\\x"), true, true, false),
        );
    }

    /// Breadcrumb coalescing follows the host canon rule:
    /// NFC/NFD spellings blame alike on macOS and stay distinct
    /// elsewhere — deterministic per host, meaningful both ways.
    #[test]
    fn breadcrumb_nfd_follows_host_rule() {
        use std::path::Path;
        let nfc = StalledPath::of(Path::new("/Volumes/Caf\u{e9}/data"));
        let nfd = StalledPath::of(Path::new("/Volumes/Cafe\u{301}/data"));
        if cfg!(target_os = "macos") {
            assert_eq!(nfc, nfd);
        } else {
            assert_ne!(nfc, nfd);
        }
    }

    /// Cross-spelling quarantine under explicit macOS rules: an
    /// NFD-shaped stall refuses both spellings' plans stalled-fast
    /// pre-spawn (zero workers, full permits) on every host.
    #[tokio::test]
    async fn nfd_spellings_share_one_stall_domain() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let stalled = StalledPath {
            prefix: KeyPrefix::Root,
            components: vec![
                "Volumes".to_string(),
                "Cafe\u{301}".to_string(),
                "data".to_string(),
            ],
        };
        {
            let mut stalled_state = tracker.stalled.lock().unwrap_or_else(|e| e.into_inner());
            stalled_state.trie.insert(&stalled);
            stalled_state.trie.insert(&stalled);
        }
        for source in ["/Volumes/Caf\u{e9}/data", "/Volumes/Cafe\u{301}/data"] {
            let plan = AdmissionPlan::for_anchored_with(
                Path::new(source),
                std::sync::Arc::from([]),
                false,
                false,
                true,
            );
            let err = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap_err();
            assert!(err.contains("stalled"), "{source}: {err}");
        }
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT);
    }

    /// Full flood on macOS: 2 timeouts on NFC `/Volumes/Café/data`
    /// refuse the NFD spelling stalled-fast (host blame spelling
    /// matches host plan spelling there).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn nfd_flood_quarantines_alias_spelling() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let hung = AdmissionPlan::for_anchored(Path::new("/Volumes/Caf\u{e9}/data"), &[]);
        for _ in 0..MAX_STALLED_PER_KEY {
            let err = run_keyed_validation_bounded(
                &tracker,
                &hung,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(Path::new("/Volumes/Caf\u{e9}/data"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let alias = AdmissionPlan::for_anchored(Path::new("/Volumes/Cafe\u{301}/data"), &[]);
        let err = run_keyed_validation_bounded(
            &tracker,
            &alias,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
    }

    /// Raw Unix bytes key injectively: `0xfe` vs `0xff`
    /// components escape distinctly (never collapsing to one
    /// replacement char as `to_string_lossy` would), and a literal
    /// U+FFFD escapes with a `_` suffix so it collides with
    /// neither.
    #[cfg(unix)]
    #[test]
    fn raw_bytes_key_injectively() {
        use std::os::unix::ffi::OsStrExt;
        let fe = split_key_parts_with(
            std::path::Path::new(std::ffi::OsStr::from_bytes(b"/mnt/raw_\xfe")),
            false,
            false,
            false,
        );
        let ff = split_key_parts_with(
            std::path::Path::new(std::ffi::OsStr::from_bytes(b"/mnt/raw_\xff")),
            false,
            false,
            false,
        );
        let lit = split_key_parts_with(
            std::path::Path::new(std::ffi::OsStr::from_bytes(b"/mnt/raw_\xef\xbf\xbdfe")),
            false,
            false,
            false,
        );
        assert_eq!(fe.1, vec!["mnt".to_string(), "raw_\u{fffd}fe".to_string()]);
        assert_eq!(ff.1, vec!["mnt".to_string(), "raw_\u{fffd}ff".to_string()]);
        assert_eq!(
            lit.1,
            vec!["mnt".to_string(), "raw_\u{fffd}_fe".to_string()]
        );
        assert_ne!(fe, ff);
        assert_ne!(fe, lit);
        assert_ne!(ff, lit);
    }

    /// Byte-distinct siblings isolate: 2 timeouts on `raw_\xfe`
    /// leave `raw_\xff` admitting and succeeding `Ok`.
    #[cfg(unix)]
    #[tokio::test]
    async fn raw_byte_siblings_isolate_independently() {
        use std::os::unix::ffi::OsStrExt;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let hung = std::ffi::OsStr::from_bytes(b"/mnt/raw_\xfe");
        let hung_plan = AdmissionPlan::for_anchored(std::path::Path::new(hung), &[]);
        for _ in 0..MAX_STALLED_PER_KEY {
            let err = run_keyed_validation_bounded(
                &tracker,
                &hung_plan,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(std::path::Path::new(hung));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let sibling = std::ffi::OsStr::from_bytes(b"/mnt/raw_\xff");
        let sibling_plan = AdmissionPlan::for_anchored(std::path::Path::new(sibling), &[]);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &sibling_plan,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
    }

    /// Lone WTF-16 surrogates escape injectively on Windows: distinct
    /// surrogates key distinctly and never collide with valid text
    /// (compile-checked everywhere via `windows-gnu` clippy).
    #[cfg(windows)]
    #[test]
    fn lone_surrogates_key_injectively() {
        use std::os::windows::ffi::OsStringExt;
        let low = std::ffi::OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800, 0x5c, 0x78]);
        let high = std::ffi::OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd801, 0x5c, 0x78]);
        let low_parts = split_key_parts_with(std::path::Path::new(&low), true, true, false);
        let high_parts = split_key_parts_with(std::path::Path::new(&high), true, true, false);
        assert!(matches!(low_parts.0, KeyPrefix::Drive('c')));
        assert_eq!(
            low_parts.1,
            vec!["\u{fffd}d800".to_string(), "x".to_string()]
        );
        assert_eq!(
            high_parts.1,
            vec!["\u{fffd}d801".to_string(), "x".to_string()]
        );
        assert_ne!(low_parts, high_parts);
        // Surrogates also survive `..` collapse in admission plans:
        // `C:\sub\..\<0xd800>\x` vs `C:\sub\..\<0xd801>\x`
        // plan distinctly (no lossy collapse before splitting).
        let low_c = std::ffi::OsString::from_wide(&[
            0x43, 0x3a, 0x5c, 0x73, 0x75, 0x62, 0x5c, 0x2e, 0x2e, 0x5c, 0xd800, 0x5c, 0x78,
        ]);
        let high_c = std::ffi::OsString::from_wide(&[
            0x43, 0x3a, 0x5c, 0x73, 0x75, 0x62, 0x5c, 0x2e, 0x2e, 0x5c, 0xd801, 0x5c, 0x78,
        ]);
        let low_plan = AdmissionPlan::for_anchored(std::path::Path::new(&low_c), &[]);
        let high_plan = AdmissionPlan::for_anchored(std::path::Path::new(&high_c), &[]);
        assert_eq!(
            low_plan.parts,
            vec!["\u{fffd}d800".to_string(), "x".to_string()]
        );
        assert_ne!(low_plan.parts, high_plan.parts);
    }

    /// Invalid UTF-8 bytes survive `..` collapse in admission
    /// plans: forced Win32 mode decodes losslessly before
    /// collapsing (the Windows lone-surrogate analogue above runs
    /// on CI; both exercise `for_anchored_with`).
    #[cfg(unix)]
    #[test]
    fn invalid_bytes_survive_collapse_injectively() {
        use std::os::unix::ffi::OsStringExt;
        let low = std::ffi::OsString::from_vec(b"C:\\sub\\..\\\x80\\x".to_vec());
        let high = std::ffi::OsString::from_vec(b"C:\\sub\\..\\\x81\\x".to_vec());
        let mounts: std::sync::Arc<[SystemMount]> = std::sync::Arc::from([]);
        let low_plan = AdmissionPlan::for_anchored_with(
            std::path::Path::new(&low),
            std::sync::Arc::clone(&mounts),
            true,
            true,
            false,
        );
        let high_plan = AdmissionPlan::for_anchored_with(
            std::path::Path::new(&high),
            mounts,
            true,
            true,
            false,
        );
        assert_eq!(
            low_plan.parts,
            vec!["\u{fffd}80".to_string(), "x".to_string()]
        );
        assert_ne!(low_plan.parts, high_plan.parts);
    }

    /// Triple-slash Unix spellings key as Root, identically to
    /// their single-slash form: same split, same (case-preserved)
    /// components, same mountinfo lookup, and mutual stall
    /// attribution in both directions. Genuine `//server/share`
    /// spellings stay Unc.
    #[test]
    fn triple_slash_sources_key_as_root() {
        use std::path::Path;
        assert_eq!(
            split_key_parts(Path::new("///mnt/dead/x")),
            split_key_parts(Path::new("/mnt/dead/x"))
        );
        assert!(matches!(
            split_key_parts(Path::new("//srv/share")).0,
            KeyPrefix::Unc
        ));
        #[cfg(unix)]
        {
            let (_, parts) = split_key_parts(Path::new("///mnt/Data/x"));
            if host_case_insensitive() {
                assert_eq!(
                    parts,
                    vec!["mnt".to_string(), "data".to_string(), "x".to_string()]
                );
            } else {
                assert_eq!(
                    parts,
                    vec!["mnt".to_string(), "Data".to_string(), "x".to_string()]
                );
            }
        }
        // Root-only mountinfo lookup applies to the triple form.
        let mounts = vec![SystemMount {
            mountpoint: "/mnt/dead".to_string(),
            fstype: "nfs".to_string(),
        }];
        let plan = AdmissionPlan::for_anchored(Path::new("///mnt/dead/x"), &mounts);
        assert_eq!(plan.domains, vec!["/mnt/dead".to_string()]);
        // Cross-retry refusal in both directions.
        let mut trie = StalledTrie::default();
        let single = StalledPath::of(Path::new("/mnt/dead/x"));
        trie.insert(&single);
        trie.insert(&single);
        let (prefix, parts) = split_key_parts(Path::new("///mnt/dead/x"));
        assert!(trie.check(&prefix, &parts, true).blame.is_some());
        let mut trie = StalledTrie::default();
        let triple = StalledPath::of(Path::new("///mnt/dead/y"));
        trie.insert(&triple);
        trie.insert(&triple);
        let (prefix, parts) = split_key_parts(Path::new("/mnt/dead/y"));
        assert!(trie.check(&prefix, &parts, true).blame.is_some());
    }

    /// Fault domains emit at `..` turning points (descent peaks)
    /// and path end over the fallback (empty mount table, so this
    /// pins identically on every host): siblings always split
    /// (`/mnt/dead` vs `/mnt/cache`), the shared parent never
    /// appears while a deeper unit exists.
    #[test]
    fn admission_plan_emits_fault_domains() {
        // (source, sorted emission)
        for (source, domains) in [
            ("/mnt/dead/x", &["/mnt/dead"][..]),
            ("/mnt/cache/x", &["/mnt/cache"][..]),
            ("/opt/data", &["/opt/data"][..]),
            ("/tmp/x/y/z", &["/tmp/x"][..]),
            ("/", &["/"][..]),
            ("//srv/share/x", &["//srv/share"][..]),
            ("C:\\Users\\dev", &["c:/users"][..]),
            ("c:/windows/system32", &["c:/windows"][..]),
            ("D:\\opt", &["d:/opt"][..]),
            ("C:", &["c:"][..]),
            ("rel/a/b", &["rel/a"][..]),
            // Traversal peaks emit their own unit plus the end.
            (
                "/tmp/key0/../../mnt/dead/data",
                &["/mnt/dead", "/tmp/key0"][..],
            ),
            (
                "/tmp/key1/../../mnt/dead/data",
                &["/mnt/dead", "/tmp/key1"][..],
            ),
            // Unix keeps exact case (`keyN`, never folded).
            ("/mnt/dead/../../tmp/keyN", &["/mnt/dead", "/tmp/keyN"][..]),
            // The report's traversal: every touched unit, never the
            // bare `/mnt` or `/` floors.
            (
                "/tmp/../mnt/dead/../../opt/data",
                &["/mnt/dead", "/opt/data", "/tmp"][..],
            ),
            ("/a/./b/c", &["/a/b"][..]),
            ("/..", &["/"][..]),
            ("c:/a/../b", &["c:/a", "c:/b"][..]),
            ("//srv/a/../share/x", &["//srv/a", "//srv/share"][..]),
            ("a/../../b", &["../b", "a"][..]),
            ("../b", &["../b"][..]),
            ("./a", &["a"][..]),
        ] {
            // Explicit Unix mode: the table pins uncollapsed
            // traversal shapes (notably `c:/a/../b`) identically on
            // every host, including windows-latest CI.
            let plan = AdmissionPlan::for_anchored_with(
                std::path::Path::new(source),
                std::sync::Arc::from([]),
                false,
                false,
                false,
            );
            assert_eq!(plan.domains, domains, "{source}");
        }
    }

    /// Win32 admission parity: non-verbatim `C:\offline\..\data`
    /// collapses to `c:/data` (never `c:/offline`) and admits
    /// cleanly even with `c:/offline` stalled, while verbatim
    /// `\\?\C:\offline\..\data` stays uncollapsed.
    #[tokio::test]
    async fn win32_admission_parity_collapses_before_keying() {
        use std::path::Path;
        let plan = AdmissionPlan::for_anchored_with(
            Path::new("C:\\offline\\..\\data"),
            std::sync::Arc::from([]),
            true,
            true,
            false,
        );
        assert_eq!(plan.domains, vec!["c:/data".to_string()]);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        {
            let mut stalled = tracker.stalled.lock().unwrap_or_else(|e| e.into_inner());
            let capped = StalledPath::of(Path::new("C:\\offline\\x"));
            stalled.trie.insert(&capped);
            stalled.trie.insert(&capped);
            stalled
                .domains
                .insert("c:/offline".to_string(), MAX_STALLED_PER_KEY);
        }
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let guard = tracker
            .admit(std::slice::from_ref(&plan), far)
            .await
            .unwrap();
        guard.release();
        // Verbatim keeps both the peak and the end.
        let verbatim = AdmissionPlan::for_anchored_with(
            Path::new("\\\\?\\C:\\offline\\..\\data"),
            std::sync::Arc::from([]),
            true,
            true,
            false,
        );
        assert_eq!(
            verbatim.domains,
            vec!["c:/data".to_string(), "c:/offline".to_string()]
        );
        // Explicit Unix mode preserves the traversal shape.
        let raw = AdmissionPlan::for_anchored_with(
            Path::new("C:\\offline\\..\\data"),
            std::sync::Arc::from([]),
            false,
            false,
            false,
        );
        assert_eq!(
            raw.domains,
            vec!["c:/data".to_string(), "c:/offline".to_string()]
        );
    }

    /// Stalled-trie semantics: exact-prefix hits (blame names the
    /// capped prefix), sibling misses, traversal-crossing hits, and
    /// full prune-back on drain — including bare-`/` hangs, which
    /// count on the prefix root.
    #[test]
    fn stalled_trie_hits_prefixes_misses_siblings_and_prunes() {
        use std::path::Path;
        let mut trie = StalledTrie::default();
        let dead = StalledPath::of(Path::new("/mnt/dead"));
        let (prefix, parts) = split_key_parts(Path::new("/mnt/dead/x"));
        assert_eq!(trie.check(&prefix, &parts, true).blame, None);
        trie.insert(&dead);
        assert_eq!(trie.check(&prefix, &parts, true).blame, None);
        trie.insert(&dead);
        assert_eq!(
            trie.check(&prefix, &parts, true).blame,
            Some("/mnt/dead".to_string())
        );
        // Sibling shares the `/mnt` node (stalled 0) but never the blame.
        let (sibling, sparts) = split_key_parts(Path::new("/mnt/cache/x"));
        assert_eq!(trie.check(&sibling, &sparts, true).blame, None);
        // A traversal crossing the stall trips on the same prefix.
        let (crossed, cparts) = split_key_parts(Path::new("/tmp/../mnt/dead/y"));
        assert_eq!(
            trie.check(&crossed, &cparts, true).blame,
            Some("/mnt/dead".to_string())
        );
        // Drain to under-cap, then to pruned-clean.
        trie.remove(&dead);
        assert_eq!(trie.check(&prefix, &parts, true).blame, None);
        trie.remove(&dead);
        assert!(trie.roots.is_empty());
        // Bare-`/` hangs block everything under the root.
        let floor = StalledPath::of(Path::new("/"));
        trie.insert(&floor);
        trie.insert(&floor);
        assert_eq!(
            trie.check(&prefix, &parts, true).blame,
            Some("/".to_string())
        );
        trie.remove(&floor);
        trie.remove(&floor);
        assert!(trie.roots.is_empty());
    }

    /// Off-trie descents never reset to root: with `/mnt/dead`
    /// stalled, `/srv/mnt/dead` (miss at `srv`) admits — while
    /// `/mnt/srv/../dead/x` (`..` pops back onto the matched
    /// `/mnt` node) is caught. (`/srv/mnt/../mnt/dead` resolves to
    /// the sibling `/srv/mnt/dead`, so it correctly admits too.)
    #[test]
    fn stalled_trie_keeps_off_trie_descents_off_trie() {
        use std::path::Path;
        let mut trie = StalledTrie::default();
        let dead = StalledPath::of(Path::new("/mnt/dead"));
        trie.insert(&dead);
        trie.insert(&dead);
        // Miss at `srv`: the whole descent stays off-trie.
        let (prefix, parts) = split_key_parts(Path::new("/srv/mnt/dead"));
        assert_eq!(trie.check(&prefix, &parts, true).blame, None);
        // `..` pops back onto the MATCHED `/mnt` node: caught.
        let (prefix, parts) = split_key_parts(Path::new("/mnt/srv/../dead/x"));
        assert_eq!(
            trie.check(&prefix, &parts, true).blame,
            Some("/mnt/dead".to_string())
        );
        // Resolves to the sibling: correctly admits.
        let (prefix, parts) = split_key_parts(Path::new("/srv/mnt/../mnt/dead"));
        assert_eq!(trie.check(&prefix, &parts, true).blame, None);
    }

    /// Unix paths are case-sensitive: stalling `/mnt/Data/x` to
    /// the cap leaves `/mnt/data/x` admitting cleanly, and
    /// mixed-case mountinfo mountpoints match exactly — while
    /// drive spellings still fold on every host.
    #[cfg(unix)]
    #[tokio::test]
    async fn keyed_validation_keeps_unix_case_sensitive() {
        use std::path::Path;
        let upper = AdmissionPlan::for_anchored(Path::new("/mnt/Data/x"), &[]);
        let lower = AdmissionPlan::for_anchored(Path::new("/mnt/data/x"), &[]);
        // Drive spellings fold on every host (semantics travel with
        // the spelling).
        let drive = AdmissionPlan::for_anchored(Path::new("C:\\USERS\\DEV"), &[]);
        assert_eq!(drive.domains, vec!["c:/users".to_string()]);
        if host_case_insensitive() {
            // Case-insensitive host: spellings coalesce onto one
            // domain, so capping it refuses the sibling.
            assert_eq!(upper.domains, vec!["/mnt/data".to_string()]);
            assert_eq!(lower.domains, vec!["/mnt/data".to_string()]);
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
            for _ in 0..MAX_STALLED_PER_KEY {
                let err = run_keyed_validation_bounded(
                    &tracker,
                    &upper,
                    &sem,
                    std::time::Duration::from_millis(10),
                    |bc| {
                        bc.report_prefix(std::path::Path::new("/mnt/Data/x"));
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        Ok::<(), String>(())
                    },
                )
                .await
                .unwrap_err();
                assert!(err.contains("timed out"), "{err}");
            }
            let err = run_keyed_validation_bounded(
                &tracker,
                &lower,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap_err();
            assert!(err.contains("stalled"), "{err}");
            // Mount matching stays exact: the folded path misses the
            // mixed-case mountpoint and falls back.
            let mounts = vec![SystemMount {
                mountpoint: "/mnt/Data".to_string(),
                fstype: "ext4".to_string(),
            }];
            let plan = AdmissionPlan::for_anchored(Path::new("/mnt/Data/x"), &mounts);
            assert_eq!(plan.domains, vec!["/mnt/data".to_string()]);
            return;
        }
        assert_eq!(upper.domains, vec!["/mnt/Data".to_string()]);
        assert_eq!(lower.domains, vec!["/mnt/data".to_string()]);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        for _ in 0..MAX_STALLED_PER_KEY {
            let err = run_keyed_validation_bounded(
                &tracker,
                &upper,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(std::path::Path::new("/mnt/Data/x"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        // The lowercase sibling admits cleanly despite the cap.
        let ok = run_keyed_validation_bounded(
            &tracker,
            &lower,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
        // Mixed-case mountinfo mountpoints match exactly.
        let mounts = vec![SystemMount {
            mountpoint: "/mnt/Data".to_string(),
            fstype: "ext4".to_string(),
        }];
        let plan = AdmissionPlan::for_anchored(Path::new("/mnt/Data/x"), &mounts);
        assert_eq!(plan.domains, vec!["/mnt/Data".to_string()]);
    }

    /// Mountinfo parsing: mountpoint is field 5, fstype follows the
    /// standalone `-`, octal escapes decode, malformed lines skip.
    #[test]
    fn parse_mountinfo_reads_mountpoints_and_fstypes() {
        let text = "36 35 98:0 / / rw,noatime master:1 - ext3 /dev/root rw,errors=continue\n\
            37 36 0:5 / /dev rw,nosuid - devtmpfs udev rw,size=1024k\n\
            38 36 0:23 / /sys rw,nosuid,nodev - sysfs sysfs rw\n\
            40 36 8:1 /data /data rw,relatime - ext4 /dev/sda1 rw\n\
            41 36 8:2 /srv/share /mnt/cache rw,relatime - xfs /dev/sdb1 rw\n\
            42 36 0:99 / /mnt/my\\040disk rw - fuse.sshfs user@host:/ rw\n\
            garbage line\n\
            43 36 8:3 / /no-dash rw,relatime ext4 /dev/sdc1 rw\n";
        let mounts = parse_mountinfo(text);
        assert_eq!(mounts.len(), 6);
        for (mountpoint, fstype) in [
            ("/", "ext3"),
            ("/dev", "devtmpfs"),
            ("/sys", "sysfs"),
            ("/data", "ext4"),
            ("/mnt/cache", "xfs"),
            ("/mnt/my disk", "fuse.sshfs"),
        ] {
            assert!(
                mounts.contains(&SystemMount {
                    mountpoint: mountpoint.to_string(),
                    fstype: fstype.to_string(),
                }),
                "{mountpoint} {fstype}"
            );
        }
    }

    /// Literal-U+FFFD mountpoints decode identically on both sides:
    /// the parsed table matches `decode_path_losslessly` output, so
    /// `/mnt/�/dead` and `/mnt/�/healthy` isolate (and the
    /// `/mnt/�dead/x` sibling never conflates with `/mnt/�/dead`).
    #[test]
    fn parse_mountinfo_decodes_replacement_char_losslessly() {
        use std::path::Path;
        let text = "40 36 8:1 /data /mnt/\u{fffd}/dead rw,relatime - ext4 /dev/sda1 rw\n\
            41 36 8:2 /data /mnt/\u{fffd}/healthy rw,relatime - ext4 /dev/sdb1 rw\n";
        let mounts = parse_mountinfo(text);
        assert_eq!(mounts.len(), 2);
        let dead = decode_path_losslessly(Path::new("/mnt/\u{fffd}/dead"));
        let healthy = decode_path_losslessly(Path::new("/mnt/\u{fffd}/healthy"));
        assert!(mounts.contains(&SystemMount {
            mountpoint: dead.clone(),
            fstype: "ext4".to_string(),
        }));
        assert!(mounts.contains(&SystemMount {
            mountpoint: healthy.clone(),
            fstype: "ext4".to_string(),
        }));
        assert_ne!(dead, healthy);
        let sibling = decode_path_losslessly(Path::new("/mnt/\u{fffd}dead/x"));
        assert_ne!(sibling, dead);
        assert!(!sibling.starts_with(&format!("{dead}/")));
    }

    /// Raw non-UTF-8 mountpoints survive table parsing: invalid
    /// bytes escape injectively instead of dropping the table.
    #[test]
    fn parse_mountinfo_bytes_decodes_raw_mountpoints() {
        let data = b"40 36 8:1 /data /mnt/raw_\xfe/dead rw,relatime - ext4 /dev/sda1 rw\n\
            41 36 8:2 /data /mnt/raw_\xff/healthy rw,relatime - ext4 /dev/sdb1 rw\n";
        let mounts = parse_mountinfo_bytes(data);
        assert_eq!(mounts.len(), 2);
        assert!(mounts.contains(&SystemMount {
            mountpoint: "/mnt/raw_\u{fffd}fe/dead".to_string(),
            fstype: "ext4".to_string(),
        }));
        assert!(mounts.contains(&SystemMount {
            mountpoint: "/mnt/raw_\u{fffd}ff/healthy".to_string(),
            fstype: "ext4".to_string(),
        }));
    }

    /// U+FFFD mount fault domains: 2 timeouts on `/mnt/�/dead/a`
    /// quarantine `/mnt/�/dead/c` (same parsed mount) while
    /// `/mnt/�/healthy/b` (sibling mount) still admits — the table
    /// and the keys decode identically.
    #[tokio::test]
    async fn replacement_char_mounts_isolate_fault_domains() {
        use std::path::Path;
        let text = "40 36 8:1 /data /mnt/\u{fffd}/dead rw,relatime - ext4 /dev/sda1 rw\n\
            41 36 8:2 /data /mnt/\u{fffd}/healthy rw,relatime - ext4 /dev/sdb1 rw\n";
        let mounts = parse_mountinfo(text);
        assert_eq!(mounts.len(), 2);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let hung = AdmissionPlan::for_anchored(Path::new("/mnt/\u{fffd}/dead/a"), &mounts);
        for _ in 0..MAX_STALLED_PER_KEY {
            let err = run_keyed_validation_bounded(
                &tracker,
                &hung,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(Path::new("/mnt/\u{fffd}/dead/a"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let quarantined = AdmissionPlan::for_anchored(Path::new("/mnt/\u{fffd}/dead/c"), &mounts);
        let err = run_keyed_validation_bounded(
            &tracker,
            &quarantined,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        let healthy = AdmissionPlan::for_anchored(Path::new("/mnt/\u{fffd}/healthy/b"), &mounts);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &healthy,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
    }

    /// Mount-aware emission: true non-virtual mountpoints win over
    /// depth-2 fallback (`/data` for `/data/job-N`, split siblings
    /// for `/mnt/dead` vs `/mnt/cache`); virtual mounts, skipped
    /// anchors, and boundary lookalikes (`/database`) fall through.
    #[test]
    fn admission_plan_prefers_mountpoints_over_fallback() {
        use std::path::Path;
        let mounts = vec![
            SystemMount {
                mountpoint: "/".to_string(),
                fstype: "ext4".to_string(),
            },
            SystemMount {
                mountpoint: "/tmp".to_string(),
                fstype: "tmpfs".to_string(),
            },
            SystemMount {
                mountpoint: "/data".to_string(),
                fstype: "ext4".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/dead".to_string(),
                fstype: "nfs".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/cache".to_string(),
                fstype: "xfs".to_string(),
            },
            SystemMount {
                mountpoint: "/scratch".to_string(),
                fstype: "tmpfs".to_string(),
            },
        ];
        for (source, domains) in [
            ("/data/job-N/x", &["/data"][..]),
            ("/mnt/dead/x", &["/mnt/dead"][..]),
            ("/mnt/cache/x", &["/mnt/cache"][..]),
            ("/scratch/x", &["/scratch/x"][..]),
            ("/tmp/x", &["/tmp/x"][..]),
            ("/database/x", &["/database/x"][..]),
        ] {
            let plan = AdmissionPlan::for_anchored(Path::new(source), &mounts);
            assert_eq!(plan.domains, domains, "{source}");
        }
    }

    /// Nested virtual mounts never inherit enclosing disk
    /// quarantine.
    ///
    /// Case A (narrow blaming): stalls on `/data/ram/dead-{0,1}`
    /// blame only those exact leaves, so `/data/ram/dead-2`,
    /// `/data/jobs/0`, `/data/ram/input`, and `/mnt/disk/ram/input`
    /// all admit and return `Ok` immediately.
    ///
    /// Case B (no false quarantine): one stall in `/data/jobs/0`
    /// (`stalled.domains["/data"] == 1`) leaves `/data/ram/input`
    /// admitting immediately.
    ///
    /// Case C (parent-capacity wait): two transient stalls in
    /// `/data/jobs/{0,1}` (and the `/mnt/disk` mirror) quarantine
    /// `/data/jobs/2` stalled-fast, while `/data/ram/input` — never
    /// 0ms-quarantined — waits cleanly in `admit` with 0 threads
    /// spawned and completes `Ok(42)` as soon as a worker unwinds.
    /// Automount keys isolate independently: with `autofs`
    /// dispatchers at depth-1 (`/net`) and depth-2+ (`/mnt/auto`),
    /// stalling one key never quarantines its siblings — each key
    /// binds its own scoped domain.
    #[tokio::test]
    async fn autofs_keys_isolate_independently() {
        use std::path::Path;
        let mounts = vec![
            SystemMount {
                mountpoint: "/net".to_string(),
                fstype: "autofs".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/auto".to_string(),
                fstype: "autofs".to_string(),
            },
        ];
        for (source, domains) in [
            ("/net/dead", &["/net/dead"][..]),
            ("/mnt/auto/a", &["/mnt/auto/a"][..]),
        ] {
            let plan = AdmissionPlan::for_anchored(Path::new(source), &mounts);
            assert_eq!(plan.domains, domains, "{source}");
            assert!(plan.parent_mounts.is_empty(), "{source}");
        }
        for (family, healthy) in [("/net", "/net/healthy"), ("/mnt/auto", "/mnt/auto/healthy")] {
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
            for n in 0..MAX_STALLED_PER_KEY {
                let source = format!("{family}/dead-{n}");
                let plan = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
                let err = run_keyed_validation_bounded(
                    &tracker,
                    &plan,
                    &sem,
                    std::time::Duration::from_millis(10),
                    move |bc| {
                        bc.report_prefix(Path::new(&source));
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        Ok::<(), String>(())
                    },
                )
                .await
                .unwrap_err();
                assert!(err.contains("timed out"), "{err}");
            }
            let probe = AdmissionPlan::for_anchored(Path::new(healthy), &mounts);
            let ok = run_keyed_validation_bounded(
                &tracker,
                &probe,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42, "{healthy}");
        }
    }

    /// `/tmp` mounts are never skipped by name: `tmpfs /tmp`
    /// keeps per-directory isolation (a stalled sibling leaves
    /// `/tmp/job-1` admitting), while a real disk/NFS `/tmp`
    /// shares one mount domain cap (two stalled siblings refuse
    /// `/tmp/job-2` stalled-fast).
    #[tokio::test]
    async fn tmp_mount_shares_cap_only_when_non_virtual() {
        use std::path::Path;
        // tmpfs: per-dir isolation.
        {
            let mounts = vec![SystemMount {
                mountpoint: "/tmp".to_string(),
                fstype: "tmpfs".to_string(),
            }];
            let plan = AdmissionPlan::for_anchored(Path::new("/tmp/job-1"), &mounts);
            assert_eq!(plan.domains, vec!["/tmp/job-1".to_string()]);
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
            for n in 0..MAX_STALLED_PER_KEY {
                let source = format!("/tmp/job-{n}");
                let stall = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
                let err = run_keyed_validation_bounded(
                    &tracker,
                    &stall,
                    &sem,
                    std::time::Duration::from_millis(10),
                    move |bc| {
                        bc.report_prefix(Path::new(&source));
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        Ok::<(), String>(())
                    },
                )
                .await
                .unwrap_err();
                assert!(err.contains("timed out"), "{err}");
            }
            let ok = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42);
        }
        // Real disk: one shared cap.
        {
            let mounts = vec![SystemMount {
                mountpoint: "/tmp".to_string(),
                fstype: "ext4".to_string(),
            }];
            let plan = AdmissionPlan::for_anchored(Path::new("/tmp/job-1"), &mounts);
            assert_eq!(plan.domains, vec!["/tmp".to_string()]);
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
            for n in 0..MAX_STALLED_PER_KEY {
                let source = format!("/tmp/job-{n}");
                let stall = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
                let err = run_keyed_validation_bounded(
                    &tracker,
                    &stall,
                    &sem,
                    std::time::Duration::from_millis(10),
                    move |bc| {
                        bc.report_prefix(Path::new(&source));
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        Ok::<(), String>(())
                    },
                )
                .await
                .unwrap_err();
                assert!(err.contains("timed out"), "{err}");
            }
            let sibling = AdmissionPlan::for_anchored(Path::new("/tmp/job-2"), &mounts);
            let err = run_keyed_validation_bounded(
                &tracker,
                &sibling,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap_err();
            assert!(err.contains("stalled"), "{err}");
        }
    }

    /// Stacked mounts resolve topmost-last: an `autofs` trigger
    /// never shadows its covering filesystem at the same point —
    /// `autofs`-before-`nfs` at `/mnt/share` shares one domain cap
    /// (and reports `/mnt/share` in parents beneath nested tmpfs),
    /// and topmost `tmpfs` over disk scopes inside the boundary.
    #[tokio::test]
    async fn stacked_mounts_resolve_topmost_last() {
        use std::path::Path;
        // Shape: covering nfs wins over the earlier autofs trigger.
        let stacked = vec![
            SystemMount {
                mountpoint: "/mnt/share".to_string(),
                fstype: "autofs".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/share".to_string(),
                fstype: "nfs".to_string(),
            },
        ];
        let plan = AdmissionPlan::for_anchored(Path::new("/mnt/share/job-0/input"), &stacked);
        assert_eq!(plan.domains, vec!["/mnt/share".to_string()]);
        // Parents: the covering mount (not the trigger) parents the
        // nested tmpfs path.
        let nested = vec![
            SystemMount {
                mountpoint: "/mnt/share".to_string(),
                fstype: "autofs".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/share".to_string(),
                fstype: "nfs".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/share/ram".to_string(),
                fstype: "tmpfs".to_string(),
            },
        ];
        let scoped = AdmissionPlan::for_anchored(Path::new("/mnt/share/ram/input"), &nested);
        assert_eq!(scoped.domains, vec!["/mnt/share/ram/input".to_string()]);
        assert_eq!(scoped.parent_mounts, vec!["/mnt/share".to_string()]);
        // Topmost tmpfs over an earlier disk mount scopes inside.
        let covered = vec![
            SystemMount {
                mountpoint: "/mnt/scratch".to_string(),
                fstype: "ext4".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/scratch".to_string(),
                fstype: "tmpfs".to_string(),
            },
        ];
        let over = AdmissionPlan::for_anchored(Path::new("/mnt/scratch/x"), &covered);
        assert_eq!(over.domains, vec!["/mnt/scratch/x".to_string()]);
        // Behavioral: siblings under the covering nfs share one cap.
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        for n in 0..MAX_STALLED_PER_KEY {
            let source = format!("/mnt/share/job-{n}");
            let stall = AdmissionPlan::for_anchored(Path::new(&source), &stacked);
            let err = run_keyed_validation_bounded(
                &tracker,
                &stall,
                &sem,
                std::time::Duration::from_millis(10),
                move |bc| {
                    bc.report_prefix(Path::new(&source));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let sibling = AdmissionPlan::for_anchored(Path::new("/mnt/share/job-2"), &stacked);
        let err = run_keyed_validation_bounded(
            &tracker,
            &sibling,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
    }

    /// A double stall at the shared `/team` parent never
    /// 0ms-quarantines the nested team paths: both probes wait
    /// cleanly in `admit` (permits pinned, tasks unfinished, 0
    /// drained) and complete `Ok` once the flood unwinds.
    #[tokio::test]
    async fn parent_flood_leaves_team_flowing() {
        use std::path::Path;
        let mounts = vec![
            SystemMount {
                mountpoint: "/team".to_string(),
                fstype: "ext4".to_string(),
            },
            SystemMount {
                mountpoint: "/team/doe".to_string(),
                fstype: "tmpfs".to_string(),
            },
        ];
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let (returned_tx, mut returned_rx) = tokio::sync::mpsc::channel::<()>(2);
        for n in 0..MAX_STALLED_PER_KEY {
            // Stalls blame the `/team` disk domain (hangs directly
            // under it — a hang at the `/team/doe` tmpfs boundary
            // would scope to `/team/doe` instead).
            let source = format!("/team/dead-{n}");
            let plan = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
            let returned_tx = returned_tx.clone();
            let err = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_millis(10),
                move |bc| {
                    bc.report_prefix(Path::new(&source));
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    let _ = returned_tx.blocking_send(());
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let mut probes = Vec::new();
        for n in 0..2 {
            let source = format!("/team/doe/jobs/{n}");
            let probe = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
            probes.push(tokio::spawn({
                let (tracker, sem) = (tracker.clone(), sem.clone());
                async move {
                    run_keyed_validation_bounded(
                        &tracker,
                        &probe,
                        &sem,
                        std::time::Duration::from_secs(30),
                        |_bc| Ok::<u32, String>(42),
                    )
                    .await
                }
            }));
        }
        // Both probes wait cleanly: 0 spawned threads (permits
        // pinned), neither task done, 0 drained.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
        for probe in &probes {
            assert!(!probe.is_finished());
        }
        assert!(returned_rx.try_recv().is_err());
        // Real permit drops on unwind recover the pool; both probes
        // then complete Ok.
        returned_rx.recv().await.unwrap();
        returned_rx.recv().await.unwrap();
        await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
        for probe in probes {
            assert_eq!(probe.await.unwrap().unwrap(), 42);
        }
    }

    #[tokio::test]
    async fn nested_virtual_mounts_stay_isolated() {
        use std::path::Path;
        let mounts = vec![
            SystemMount {
                mountpoint: "/data".to_string(),
                fstype: "ext4".to_string(),
            },
            SystemMount {
                mountpoint: "/data/ram".to_string(),
                fstype: "tmpfs".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/disk".to_string(),
                fstype: "ext4".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/disk/ram".to_string(),
                fstype: "tmpfs".to_string(),
            },
        ];
        for (source, domains, parents) in [
            ("/data/ram/input", &["/data/ram/input"][..], &["/data"][..]),
            (
                "/mnt/disk/ram/input",
                &["/mnt/disk/ram/input"][..],
                &["/mnt/disk"][..],
            ),
        ] {
            let plan = AdmissionPlan::for_anchored(Path::new(source), &mounts);
            assert_eq!(plan.domains, domains, "{source}");
            assert_eq!(plan.parent_mounts, parents, "{source}");
        }
        // Case A: leaf stalls blame leaves only; every sibling and
        // the nested paths admit immediately.
        {
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
            for n in 0..MAX_STALLED_PER_KEY {
                let source = format!("/data/ram/dead-{n}");
                let plan = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
                let err = run_keyed_validation_bounded(
                    &tracker,
                    &plan,
                    &sem,
                    std::time::Duration::from_millis(10),
                    move |bc| {
                        bc.report_prefix(Path::new(&source));
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        Ok::<(), String>(())
                    },
                )
                .await
                .unwrap_err();
                assert!(err.contains("timed out"), "{err}");
            }
            for source in [
                "/data/ram/dead-2",
                "/data/jobs/0",
                "/data/ram/input",
                "/mnt/disk/ram/input",
            ] {
                let probe = AdmissionPlan::for_anchored(Path::new(source), &mounts);
                let ok = run_keyed_validation_bounded(
                    &tracker,
                    &probe,
                    &sem,
                    std::time::Duration::from_secs(5),
                    |_bc| Ok::<u32, String>(42),
                )
                .await
                .unwrap();
                assert_eq!(ok, 42, "{source}");
            }
        }
        // Case B: a single disk stall leaves the nested path
        // admitting immediately (headroom for one).
        {
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
            let stall = AdmissionPlan::for_anchored(Path::new("/data/jobs/0"), &mounts);
            let err = run_keyed_validation_bounded(
                &tracker,
                &stall,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(Path::new("/data/jobs/0"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
            let ram = AdmissionPlan::for_anchored(Path::new("/data/ram/input"), &mounts);
            let ok = run_keyed_validation_bounded(
                &tracker,
                &ram,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42);
        }
        // Case C: transient disk stalls quarantine the disk sibling
        // fast while the nested path waits cleanly (0 spawned
        // threads) and completes on the first unwind. Mirrored on
        // both mount families with fresh trackers.
        for disk in ["/data", "/mnt/disk"] {
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
            let (returned_tx, mut returned_rx) = tokio::sync::mpsc::channel::<()>(2);
            for n in 0..MAX_STALLED_PER_KEY {
                let source = format!("{disk}/jobs/{n}");
                let plan = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
                let returned_tx = returned_tx.clone();
                let err = run_keyed_validation_bounded(
                    &tracker,
                    &plan,
                    &sem,
                    std::time::Duration::from_millis(10),
                    move |bc| {
                        bc.report_prefix(Path::new(&source));
                        std::thread::sleep(std::time::Duration::from_millis(300));
                        let _ = returned_tx.blocking_send(());
                        Ok::<(), String>(())
                    },
                )
                .await
                .unwrap_err();
                assert!(err.contains("timed out"), "{err}");
            }
            let jobs2 = AdmissionPlan::for_anchored(Path::new(&format!("{disk}/jobs/2")), &mounts);
            let err = run_keyed_validation_bounded(
                &tracker,
                &jobs2,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap_err();
            assert!(err.contains("stalled"), "{err}");
            let ram_source = format!("{disk}/ram/input");
            let ram = AdmissionPlan::for_anchored(Path::new(&ram_source), &mounts);
            let ram_task = tokio::spawn({
                let (tracker, sem) = (tracker.clone(), sem.clone());
                async move {
                    run_keyed_validation_bounded(
                        &tracker,
                        &ram,
                        &sem,
                        std::time::Duration::from_secs(30),
                        |_bc| Ok::<u32, String>(42),
                    )
                    .await
                }
            });
            // Still waiting (nothing spawned) well before any unwind.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
            // First unwind opens the parent gate: completes Ok.
            returned_rx.recv().await.unwrap();
            assert_eq!(ram_task.await.unwrap().unwrap(), 42);
            returned_rx.recv().await.unwrap();
            await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
        }
    }

    /// Parent-mount metadata flood bound: 16 concurrent tenant
    /// validations through one NFS parent admit exactly 2 workers
    /// (shared `/data` parent capacity); once both hang at
    /// `Prefix("/data")` and time out, the remaining waiters
    /// refuse stalled-fast on wake instead of spawning — 2 global
    /// permits held, full recovery on worker exit. A single stall
    /// limits concurrent retries to 1 via the same parent gate.
    #[tokio::test]
    async fn keyed_validation_bounds_parent_mount_metadata_flood() {
        use std::path::Path;
        let mut mounts = vec![SystemMount {
            mountpoint: "/data".to_string(),
            fstype: "nfs".to_string(),
        }];
        for n in 0..16 {
            mounts.push(SystemMount {
                mountpoint: format!("/data/tenant-{n}"),
                fstype: "nfs".to_string(),
            });
        }
        let probe = AdmissionPlan::for_anchored(Path::new("/data/tenant-0/volume"), &mounts);
        assert_eq!(probe.domains, vec!["/data/tenant-0".to_string()]);
        assert_eq!(probe.parent_mounts, vec!["/data".to_string()]);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        // Phase A: the shared parent caps concurrent entries at 2 —
        // two parked workers, a third waiter expires waiting.
        let (returned_tx, mut returned_rx) = tokio::sync::mpsc::channel::<()>(16);
        for n in 0..2 {
            let started = std::sync::Arc::new(tokio::sync::Notify::new());
            tokio::spawn({
                let (tracker, sem) = (tracker.clone(), sem.clone());
                let started = std::sync::Arc::clone(&started);
                let returned_tx = returned_tx.clone();
                let source = format!("/data/tenant-{n}/volume");
                let plan = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
                async move {
                    run_keyed_validation_bounded(
                        &tracker,
                        &plan,
                        &sem,
                        std::time::Duration::from_secs(30),
                        move |_bc| {
                            started.notify_one();
                            std::thread::sleep(std::time::Duration::from_millis(300));
                            let _ = returned_tx.blocking_send(());
                            Ok::<(), String>(())
                        },
                    )
                    .await
                }
            });
            started.notified().await;
        }
        let waiter = AdmissionPlan::for_anchored(Path::new("/data/tenant-2/volume"), &mounts);
        let err = run_keyed_validation_bounded(
            &tracker,
            &waiter,
            &sem,
            std::time::Duration::from_millis(50),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("timed out waiting"), "{err}");
        returned_rx.recv().await.unwrap();
        returned_rx.recv().await.unwrap();
        // Phase B: two hangs at the parent plant the blame; 14
        // concurrent retries then refuse stalled-fast at 0ms
        // without spawning, holding exactly 2 permits.
        for n in 0..MAX_STALLED_PER_KEY {
            let source = format!("/data/tenant-{n}/volume");
            let plan = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
            let returned_tx = returned_tx.clone();
            let err = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_millis(10),
                move |bc| {
                    bc.report_prefix(Path::new("/data"));
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    let _ = returned_tx.blocking_send(());
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let mut tasks = Vec::new();
        for n in 2..16 {
            let (tracker, sem) = (tracker.clone(), sem.clone());
            let source = format!("/data/tenant-{n}/volume");
            let plan = AdmissionPlan::for_anchored(Path::new(&source), &mounts);
            tasks.push(tokio::spawn(async move {
                run_keyed_validation_bounded(
                    &tracker,
                    &plan,
                    &sem,
                    std::time::Duration::from_secs(5),
                    |_bc| Ok::<u32, String>(42),
                )
                .await
                .unwrap_err()
            }));
        }
        for task in tasks {
            let err = task.await.unwrap();
            assert!(err.contains("stalled"), "{err}");
        }
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
        // Recovery once both hung workers exit.
        returned_rx.recv().await.unwrap();
        returned_rx.recv().await.unwrap();
        let fresh = AdmissionPlan::for_anchored(Path::new("/data/tenant-0/volume"), &mounts);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &fresh,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
        await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
        // Single stall limits concurrent retries to 1 through the
        // same parent gate.
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let lone = AdmissionPlan::for_anchored(Path::new("/data/tenant-0/volume"), &mounts);
        let err = run_keyed_validation_bounded(
            &tracker,
            &lone,
            &sem,
            std::time::Duration::from_millis(10),
            |bc| {
                bc.report_prefix(Path::new("/data"));
                std::thread::sleep(std::time::Duration::from_secs(5));
                Ok::<(), String>(())
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        let started = std::sync::Arc::new(tokio::sync::Notify::new());
        tokio::spawn({
            let (tracker, sem) = (tracker.clone(), sem.clone());
            let started = std::sync::Arc::clone(&started);
            let lone = lone.clone();
            async move {
                run_keyed_validation_bounded(
                    &tracker,
                    &lone,
                    &sem,
                    std::time::Duration::from_secs(30),
                    move |_bc| {
                        started.notify_one();
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        Ok::<(), String>(())
                    },
                )
                .await
            }
        });
        started.notified().await;
        let other = AdmissionPlan::for_anchored(Path::new("/data/tenant-1/volume"), &mounts);
        let err = run_keyed_validation_bounded(
            &tracker,
            &other,
            &sem,
            std::time::Duration::from_millis(50),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("timed out waiting"), "{err}");
    }

    /// Sibling mount isolation: 2 timeouts on `/mnt/dead/x` (plus
    #[tokio::test]
    async fn keyed_validation_isolates_sibling_mounts() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let dead = AdmissionPlan::for_anchored(Path::new("/mnt/dead/x"), &[]);
        let cache = AdmissionPlan::for_anchored(Path::new("/mnt/cache/x"), &[]);
        for i in 0..4 {
            let err = run_keyed_validation_bounded(
                &tracker,
                &dead,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(std::path::Path::new("/mnt/dead"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            if i < MAX_STALLED_PER_KEY {
                assert!(err.contains("timed out"), "#{i}: {err}");
            } else {
                assert!(err.contains("stalled"), "#{i}: {err}");
            }
            // Sibling passes immediately after every dead retry.
            let ok = run_keyed_validation_bounded(
                &tracker,
                &cache,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42);
        }
        // Exactly the 2 hung threads hold global slots.
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
    }

    /// Symlink-following attribution: `/tmp/portal -> /mnt/dead`
    /// stalling inside `/mnt/dead` blames `/mnt/dead` only (the
    /// succeeded portal traversal is never quarantined). Portal
    /// retries refuse stalled-fast at the `enter_target` gate with
    /// zero probes landing on `/mnt/dead`; a directly hung link
    /// probe still refuses in admit; healthy neighbors — including
    /// a sibling reached THROUGH a live link — pass immediately.
    /// The traced walk reports the real steps; only the hang
    /// inside the dead target is simulated.
    /// On Windows the TempDir portal usually lives under the user
    /// profile, so the Windows half pins the lexical profile
    /// refusal then (zero permits held, zero stalls charged);
    /// allowed scratch (TEMP outside any refused tree) runs the
    /// full walk instead.
    #[tokio::test]
    async fn keyed_validation_attributes_symlink_hang() {
        #[cfg(unix)]
        portal_hang_full_walk().await;
        #[cfg(windows)]
        portal_hang_windows().await;
    }

    /// Full hang/attribution flow: runs on unix always, and on
    /// Windows whenever TempDir scratch is allowed.
    async fn portal_hang_full_walk() {
        use std::path::Path;
        let dir = runner_core::test_support::TempDir::new("oci-portal").unwrap();
        let portal = dir.path().join("portal");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink("/mnt/dead/data", &portal).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file("/mnt/dead/data", &portal).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping portal test");
            return;
        }
        let source = portal.join("x");
        let plan = AdmissionPlan::for_anchored(&source, &[]);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        for i in 0..4 {
            let source = source.clone();
            let err = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_millis(10),
                move |bc| {
                    // Real gated walk: prefixes land in the
                    // breadcrumb, and the revealed target passes
                    // admission before probing... (once capped,
                    // later iterations refuse right here).
                    validate_user_volume_source_traced_gated(
                        &source,
                        |step| bc.report_step(&step),
                        |target| bc.enter_target(target),
                        cfg!(windows),
                    )?;
                    // ...then the probe into `/mnt/dead` hangs.
                    bc.report_prefix(std::path::Path::new("/mnt/dead"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            if i < MAX_STALLED_PER_KEY {
                assert!(err.contains("timed out"), "#{i}: {err}");
            } else {
                assert!(err.contains("stalled"), "#{i}: {err}");
            }
        }
        // Exactly the 2 hung threads hold global slots.
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
        // The dead target refuses stalled-fast in admit.
        let dead = AdmissionPlan::for_anchored(Path::new("/mnt/dead/y"), &[]);
        let err = run_keyed_validation_bounded(
            &tracker,
            &dead,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        // The portal spelling retries through the gated walk: the
        // target gate refuses before a single probe lands on
        // `/mnt/dead`, leaking no permits.
        let probed_dead = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let err = run_keyed_validation_bounded(
            &tracker,
            &plan,
            &sem,
            std::time::Duration::from_secs(5),
            {
                let source = source.clone();
                let probed_dead = std::sync::Arc::clone(&probed_dead);
                move |bc| {
                    validate_user_volume_source_traced_gated(
                        &source,
                        |step| {
                            if let TracedStep::Prefix(prefix) = &step {
                                if prefix.starts_with("/mnt/dead") {
                                    probed_dead.store(true, std::sync::atomic::Ordering::SeqCst);
                                }
                            }
                            bc.report_step(&step)
                        },
                        |target| bc.enter_target(target),
                        cfg!(windows),
                    )?;
                    Ok::<u32, String>(42)
                }
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        assert!(
            !probed_dead.load(std::sync::atomic::Ordering::SeqCst),
            "retry probed the dead target"
        );
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
        // A directly hung link probe still refuses in admit: cap
        // the link path itself and the spelling refuses pre-spawn.
        {
            let mut stalled = tracker.stalled.lock().unwrap_or_else(|e| e.into_inner());
            let link = StalledPath::of(&portal);
            stalled.trie.insert(&link);
            stalled.trie.insert(&link);
        }
        let err = run_keyed_validation_bounded(
            &tracker,
            &plan,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
        for healthy in ["/tmp/healthy", "/mnt/cache/z"] {
            let probe = AdmissionPlan::for_anchored(Path::new(healthy), &[]);
            let ok = run_keyed_validation_bounded(
                &tracker,
                &probe,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42);
        }
    }

    #[cfg(windows)]
    async fn portal_hang_windows() {
        let dir = runner_core::test_support::TempDir::new("oci-portal").unwrap();
        if !crate::mounts::temp_scratch_refused_by_policy(dir.path()) {
            // Allowed scratch: run the full hang/attribution flow.
            portal_hang_full_walk().await;
            return;
        }
        let portal = dir.path().join("portal");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink("/mnt/dead/data", &portal).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file("/mnt/dead/data", &portal).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping portal test");
            return;
        }
        let source = portal.join("x");
        let plan = AdmissionPlan::for_anchored(&source, &[]);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        use crate::mounts::check_volume_tree;
        // TempDir scratch lives under the user profile: the
        // exact profile rule fires, and the keyed run refuses
        // fast with zero permits held and zero stalls charged.
        let rule = check_volume_tree(&source, &source).unwrap_err();
        assert!(rule.contains("user profiles"), "{rule}");
        let owned = source.clone();
        let err = run_keyed_validation_bounded(
            &tracker,
            &plan,
            &sem,
            std::time::Duration::from_millis(10),
            move |_bc| {
                validate_user_volume_source_traced_gated(
                    &owned,
                    |_| Ok(()),
                    |_| Ok(()),
                    cfg!(windows),
                )?;
                Ok::<(), String>(())
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("user profiles"), "{err}");
        await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
    }

    /// Healthy symlink ancestors never quarantine descendant
    /// siblings: with `<dir>/volumes -> /mnt`, two hangs inside
    /// `/mnt/dead/job-N` leave `<dir>/volumes/cache` completing
    /// `Ok` through the live link, while `<dir>/volumes/dead/job-2`
    /// refuses at 0ms via the target gate.
    #[cfg(unix)]
    #[tokio::test]
    async fn keyed_validation_healthy_symlink_sibling_unaffected() {
        use std::path::Path;
        let dir = runner_core::test_support::TempDir::new("oci-volumes").unwrap();
        let volumes = dir.path().join("volumes");
        let made = std::os::unix::fs::symlink("/mnt", &volumes).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping volumes test");
            return;
        }
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        for n in 0..MAX_STALLED_PER_KEY {
            let source = volumes.join(format!("dead/job-{n}"));
            let plan = AdmissionPlan::for_anchored(&source, &[]);
            let hung = format!("/mnt/dead/job-{n}");
            let err = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_millis(10),
                move |bc| {
                    // Real gated walk THROUGH the live link, then
                    // the probe inside the dead target hangs.
                    validate_user_volume_source_traced_gated(
                        &source,
                        |step| bc.report_step(&step),
                        |target| bc.enter_target(target),
                        cfg!(windows),
                    )
                    .unwrap();
                    bc.report_prefix(Path::new(&hung));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        // The healthy sibling completes THROUGH the live link.
        let healthy_source = volumes.join("cache");
        let healthy_plan = AdmissionPlan::for_anchored(&healthy_source, &[]);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &healthy_plan,
            &sem,
            std::time::Duration::from_secs(5),
            move |bc| {
                validate_user_volume_source_traced_gated(
                    &healthy_source,
                    |step| bc.report_step(&step),
                    |target| bc.enter_target(target),
                    cfg!(windows),
                )?;
                Ok::<u32, String>(42)
            },
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
        // A third dead sibling refuses at the target gate.
        let dead_source = volumes.join("dead/job-2");
        let dead_plan = AdmissionPlan::for_anchored(&dead_source, &[]);
        let err = run_keyed_validation_bounded(
            &tracker,
            &dead_plan,
            &sem,
            std::time::Duration::from_secs(5),
            move |bc| {
                validate_user_volume_source_traced_gated(
                    &dead_source,
                    |step| bc.report_step(&step),
                    |target| bc.enter_target(target),
                    cfg!(windows),
                )?;
                Ok::<u32, String>(42)
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
    }

    /// Cancelled validations settle at once: aborting validations
    /// blocked inside `/mnt/dead` releases `/tmp` immediately (a
    /// `/tmp` launch admits without waiting) while each detached
    /// worker keeps its semaphore permit until it returns. The
    /// second abort trips the `/mnt/dead` cap, so the dead target
    /// refuses stalled-fast from then on.
    #[tokio::test]
    async fn keyed_validation_cancel_releases_unrelated_domains() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let plan = AdmissionPlan::for_anchored_with(
            Path::new("/tmp/../mnt/dead/x"),
            std::sync::Arc::from([]),
            false,
            false,
            false,
        );
        for _ in 0..2 {
            let started = std::sync::Arc::new(tokio::sync::Notify::new());
            let handle = tokio::spawn({
                let (tracker, sem, plan) = (tracker.clone(), sem.clone(), plan.clone());
                let started = std::sync::Arc::clone(&started);
                async move {
                    run_keyed_validation_bounded(
                        &tracker,
                        &plan,
                        &sem,
                        std::time::Duration::from_secs(30),
                        move |bc| {
                            bc.report_prefix(std::path::Path::new("/mnt/dead"));
                            started.notify_one();
                            std::thread::sleep(std::time::Duration::from_secs(5));
                            Ok::<(), String>(())
                        },
                    )
                    .await
                }
            });
            // Abort only once the worker is inside (spawned and
            // reporting), so the cancel guard settles a live call.
            started.notified().await;
            handle.abort();
            let _ = handle.await;
        }
        // `/tmp` admits immediately: no waiting on the dead domain.
        let tmp = AdmissionPlan::for_anchored(Path::new("/tmp/probe"), &[]);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &tmp,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
        // Both cancels blamed `/mnt/dead`: the dead target refuses
        // stalled-fast without spawning.
        let dead = AdmissionPlan::for_anchored(Path::new("/mnt/dead/y"), &[]);
        let err = run_keyed_validation_bounded(
            &tracker,
            &dead,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        // Both detached workers still hold their global slots.
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
    }

    /// Total 2-worker ceiling: one timed-out worker (`stalled =
    /// 1`) leaves room for exactly one concurrent retry (`1 + 1 =
    /// 2`) — a second concurrent retry waits out its budget while
    /// an unrelated path runs unobstructed.
    #[tokio::test]
    async fn keyed_validation_caps_active_plus_stalled_per_path() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let half = AdmissionPlan::for_anchored(Path::new("/tmp/halfdead"), &[]);
        // One timeout parks `stalled = 1` (its worker still sleeps).
        let err = run_keyed_validation_bounded(
            &tracker,
            &half,
            &sem,
            std::time::Duration::from_millis(10),
            |_bc| {
                std::thread::sleep(std::time::Duration::from_secs(5));
                Ok::<(), String>(())
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        // First concurrent retry admits (`0 + 1 < 2`).
        let started = std::sync::Arc::new(tokio::sync::Notify::new());
        tokio::spawn({
            let (tracker, sem, half) = (tracker.clone(), sem.clone(), half.clone());
            let started = std::sync::Arc::clone(&started);
            async move {
                run_keyed_validation_bounded(
                    &tracker,
                    &half,
                    &sem,
                    std::time::Duration::from_secs(30),
                    move |_bc| {
                        started.notify_one();
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        Ok::<(), String>(())
                    },
                )
                .await
            }
        });
        started.notified().await;
        // Second concurrent retry sees `1 + 1 = 2`: waits, expires.
        let err = run_keyed_validation_bounded(
            &tracker,
            &half,
            &sem,
            std::time::Duration::from_millis(50),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("timed out waiting"), "{err}");
        // Unrelated path (`matched = 0`, own domain) runs at once.
        let other = AdmissionPlan::for_anchored(Path::new("/tmp/other"), &[]);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &other,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
        // Exactly the timed-out worker + the first retry hold slots.
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
    }

    /// Failed-mount domain bound: 16 sequential hangs inside
    /// `/mnt/dead/job-N` (each blaming only its own child path)
    /// spawn exactly 2 workers — further siblings refuse
    /// stalled-fast on the retained `/mnt/dead` domain charge —
    /// while traversal companions release immediately,
    /// `/mnt/cache` stays green, and the domain recovers once
    /// both workers return. Pinned with mountinfo matches and
    /// pure depth-2 fallback alike.
    #[tokio::test]
    async fn keyed_validation_bounds_failed_mount_domain() {
        use std::path::Path;
        let mounts = [
            SystemMount {
                mountpoint: "/mnt/dead".to_string(),
                fstype: "nfs".to_string(),
            },
            SystemMount {
                mountpoint: "/mnt/cache".to_string(),
                fstype: "xfs".to_string(),
            },
        ];
        for mount_set in [&mounts[..], &[][..]] {
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
            let mut returned = Vec::new();
            for n in 0..16 {
                let source = format!("/opt/portal/../../mnt/dead/job-{n}");
                let plan = AdmissionPlan::for_anchored_with(
                    Path::new(&source),
                    std::sync::Arc::from(mount_set),
                    false,
                    false,
                    false,
                );
                if n == 0 {
                    assert_eq!(
                        plan.domains,
                        vec!["/mnt/dead".to_string(), "/opt/portal".to_string()]
                    );
                }
                let hung = format!("/mnt/dead/job-{n}");
                let returned_now = std::sync::Arc::new(tokio::sync::Notify::new());
                if n < MAX_STALLED_PER_KEY {
                    returned.push(std::sync::Arc::clone(&returned_now));
                }
                let err = run_keyed_validation_bounded(
                    &tracker,
                    &plan,
                    &sem,
                    std::time::Duration::from_millis(10),
                    move |bc| {
                        bc.report_prefix(Path::new(&hung));
                        std::thread::sleep(std::time::Duration::from_millis(300));
                        returned_now.notify_one();
                        Ok::<(), String>(())
                    },
                )
                .await
                .unwrap_err();
                if n < MAX_STALLED_PER_KEY {
                    assert!(err.contains("timed out"), "#{n}: {err}");
                } else {
                    assert!(err.contains("stalled"), "#{n}: {err}");
                }
            }
            // Exactly the 2 hung workers hold global slots.
            assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
            // Traversal companion released immediately.
            let portal = AdmissionPlan::for_anchored(Path::new("/opt/portal/x"), mount_set);
            let ok = run_keyed_validation_bounded(
                &tracker,
                &portal,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42);
            // Healthy sibling mount unaffected.
            let cache = AdmissionPlan::for_anchored(Path::new("/mnt/cache/ok"), mount_set);
            let ok = run_keyed_validation_bounded(
                &tracker,
                &cache,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42);
            // Both workers return: the domain recovers cleanly.
            for returned_now in returned {
                returned_now.notified().await;
            }
            let retry = AdmissionPlan::for_anchored(Path::new("/mnt/dead/job-99"), mount_set);
            let ok = run_keyed_validation_bounded(
                &tracker,
                &retry,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42);
            await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
        }
    }

    /// Wait (bounded) for detached workers to exit and drop
    /// their semaphore permits: `Completed` receipt races thread
    /// exit, so an immediate count can lag by one.
    async fn await_permits(sem: &std::sync::Arc<tokio::sync::Semaphore>, expected: usize) {
        let start = std::time::Instant::now();
        while sem.available_permits() != expected {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "permits stuck at {}, want {expected}",
                sem.available_permits()
            );
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    /// Production-shaped gated validator for the alias tests:
    /// `with_mount_traced_gated` with breadcrumb step reports and
    /// `enter_target` admission on every revealed destination.
    #[cfg(unix)]
    fn gated_validate_one(volume: &OciVolume, breadcrumb: &Breadcrumb) -> Result<OciMount, String> {
        let mut spec = OciBundleSpec::new(Vec::new(), Vec::new()).with_mount_traced_gated(
            &volume.source,
            &volume.destination,
            volume.readonly,
            |step| breadcrumb.report_step(&step),
            |target| breadcrumb.enter_target(target),
        )?;
        spec.mounts
            .pop()
            .ok_or_else(|| "volume produced no mount".to_string())
    }

    /// Plan shape behind uncollapsed admission: lex-first
    /// collapse reduces `C:\links\..\offline\..\data\x` to
    /// `c:/data`, while the uncollapsed form preserves every
    /// intermediate climb (`c:/links`, `c:/offline`) as its own
    /// domain. Host-independent: pure spelling logic.
    #[test]
    fn anchored_plans_preserve_climbs_without_lex_first() {
        use std::path::Path;
        let target = Path::new("C:\\links\\..\\offline\\..\\data\\x");
        let collapsed =
            AdmissionPlan::for_anchored_with(target, std::sync::Arc::from([]), true, true, false);
        assert_eq!(collapsed.domains, vec!["c:/data".to_string()]);
        let preserved =
            AdmissionPlan::for_anchored_with(target, std::sync::Arc::from([]), false, false, false);
        assert_eq!(
            preserved.domains,
            vec![
                "c:/data".to_string(),
                "c:/links".to_string(),
                "c:/offline".to_string()
            ]
        );
    }

    /// Direct `enter_target` on an uncollapsed `..`-bearing target
    /// refuses, defers, and charges on the intermediate climb
    /// (`c:/offline`) — never just the collapsed destination.
    /// Host-independent (the `..` turning points derive on every
    /// host); on Windows this is the behavior the lex-first
    /// collapse used to erase.
    #[tokio::test]
    async fn enter_target_preserves_intermediate_climbs() {
        use std::path::Path;
        let target = "C:\\links\\..\\offline\\..\\data\\x";
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        // Capped climb refuses.
        {
            let tracker = std::sync::Arc::new(KeyTracker::default());
            tracker
                .stalled
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .domains
                .insert("c:/offline".to_string(), MAX_STALLED_PER_KEY);
            let plan = AdmissionPlan::for_anchored(Path::new("/tmp/alias-w0"), &[]);
            let guard = tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap();
            let bc = Breadcrumb {
                guard: std::sync::Arc::clone(&guard),
            };
            let err = bc.enter_target(Path::new(target)).unwrap_err();
            assert!(
                matches!(err, TargetHalt::Refused(_)) && format!("{err:?}").contains("c:/offline"),
                "capped climb must refuse, got {err:?}"
            );
            guard.release();
        }
        // Busy climb defers with the plan stashed.
        {
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let busy = AdmissionPlan::for_anchored(Path::new("C:\\offline\\x"), &[]);
            let _held = [
                tracker
                    .admit(std::slice::from_ref(&busy), far)
                    .await
                    .unwrap(),
                tracker
                    .admit(std::slice::from_ref(&busy), far)
                    .await
                    .unwrap(),
            ];
            let plan = AdmissionPlan::for_anchored(Path::new("/tmp/alias-w1"), &[]);
            let guard = tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap();
            let bc = Breadcrumb {
                guard: std::sync::Arc::clone(&guard),
            };
            let err = bc.enter_target(Path::new(target)).unwrap_err();
            assert!(
                matches!(err, TargetHalt::Deferred),
                "busy climb must defer, got {err:?}"
            );
            assert!(guard.books.lock().unwrap().deferred_target.is_some());
            guard.release();
        }
        // Clear climb proceeds and charges the climb in books.
        {
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let plan = AdmissionPlan::for_anchored(Path::new("/tmp/alias-w2"), &[]);
            let guard = tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap();
            let bc = Breadcrumb {
                guard: std::sync::Arc::clone(&guard),
            };
            bc.enter_target(Path::new(target)).unwrap();
            match &guard.books.lock().unwrap().mode {
                BooksMode::Active(domains) => {
                    assert!(domains.contains(&"c:/offline".to_string()), "{domains:?}");
                }
                _ => panic!("expected Active books after proceed"),
            }
            guard.release();
        }
    }

    /// Entering targets under virtual boundaries never charges
    /// bare parents or dispatcher prefixes: `/mnt/auto/healthy`
    /// (`autofs`) and `/tmp/job-1/x` (`tmpfs`) charge only their
    /// scoped domains — never `/mnt`, `/mnt/auto`, or `/tmp`.
    #[tokio::test]
    async fn enter_target_never_charges_bare_boundaries() {
        use std::path::Path;
        for (mountpoint, fstype, target, scoped, bare) in [
            (
                "/mnt/auto",
                "autofs",
                "/mnt/auto/healthy",
                "/mnt/auto/healthy",
                &["/mnt", "/mnt/auto"][..],
            ),
            ("/tmp", "tmpfs", "/tmp/job-1/x", "/tmp/job-1", &["/tmp"][..]),
        ] {
            let mounts = vec![SystemMount {
                mountpoint: mountpoint.to_string(),
                fstype: fstype.to_string(),
            }];
            let tracker = std::sync::Arc::new(KeyTracker::default());
            let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let plan = AdmissionPlan::for_anchored(Path::new(target), &mounts);
            let guard = tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap();
            let bc = Breadcrumb {
                guard: std::sync::Arc::clone(&guard),
            };
            bc.enter_target(Path::new(target)).unwrap();
            match &guard.books.lock().unwrap().mode {
                BooksMode::Active(domains) => {
                    assert!(
                        domains.contains(&scoped.to_string()),
                        "{target}: {domains:?}"
                    );
                    for b in bare {
                        assert!(!domains.contains(&b.to_string()), "{target}: {domains:?}");
                    }
                }
                _ => panic!("expected Active books for {target}"),
            }
            guard.release();
        }
    }

    /// Pre-probe target gate verdicts, distinguished directly: a
    /// capped destination refuses (no defer round-trip), a merely
    /// busy one defers with the plan stashed, and a clear one
    /// proceeds with its domains charged into the books.
    #[tokio::test]
    async fn enter_target_distinguishes_refuse_defer_proceed() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        // Capped destination: trie + domain both at cap.
        {
            let mut stalled = tracker.stalled.lock().unwrap_or_else(|e| e.into_inner());
            let capped = StalledPath::of(Path::new("/mnt/dead/data"));
            stalled.trie.insert(&capped);
            stalled.trie.insert(&capped);
            stalled
                .domains
                .insert("/mnt/dead".to_string(), MAX_STALLED_PER_KEY);
        }
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let plan = AdmissionPlan::for_anchored(Path::new("/tmp/alias-0"), &[]);
        let guard = tracker
            .admit(std::slice::from_ref(&plan), far)
            .await
            .unwrap();
        let bc = Breadcrumb {
            guard: std::sync::Arc::clone(&guard),
        };
        let err = bc.enter_target(Path::new("/mnt/dead/data")).unwrap_err();
        assert!(
            matches!(err, TargetHalt::Refused(_)),
            "capped target must refuse, got {err:?}"
        );
        // No stash on refusal.
        assert!(guard.books.lock().unwrap().deferred_target.is_none());
        guard.release();
        // Busy destination: live workers hold both slots, nothing
        // stalled — defers with the plan stashed.
        let busy = AdmissionPlan::for_anchored(Path::new("/mnt/busy/x"), &[]);
        let _held = [
            tracker
                .admit(std::slice::from_ref(&busy), far)
                .await
                .unwrap(),
            tracker
                .admit(std::slice::from_ref(&busy), far)
                .await
                .unwrap(),
        ];
        let plan = AdmissionPlan::for_anchored(Path::new("/tmp/alias-1"), &[]);
        let guard = tracker
            .admit(std::slice::from_ref(&plan), far)
            .await
            .unwrap();
        let bc = Breadcrumb {
            guard: std::sync::Arc::clone(&guard),
        };
        let err = bc.enter_target(Path::new("/mnt/busy/x")).unwrap_err();
        assert!(
            matches!(err, TargetHalt::Deferred),
            "busy target must defer, got {err:?}"
        );
        assert!(guard.books.lock().unwrap().deferred_target.is_some());
        guard.release();
        // Clear destination: proceeds, domains charged in books.
        let plan = AdmissionPlan::for_anchored(Path::new("/tmp/alias-2"), &[]);
        let guard = tracker
            .admit(std::slice::from_ref(&plan), far)
            .await
            .unwrap();
        let bc = Breadcrumb {
            guard: std::sync::Arc::clone(&guard),
        };
        bc.enter_target(Path::new("/mnt/fresh/data")).unwrap();
        let books = guard.books.lock().unwrap();
        let BooksMode::Active(domains) = &books.mode else {
            panic!("expected Active books, got {:?}", books.mode);
        };
        assert!(domains.contains(&"/mnt/fresh".to_string()), "{domains:?}");
        drop(books);
        guard.release();
    }

    /// Settled stragglers fail closed at the target gate: after
    /// `mark_timeout` or `release` converts the books, `enter_target`
    /// refuses without touching `active` or stashing a deferred
    /// plan — never probing the new target uncounted.
    #[tokio::test]
    async fn enter_target_refuses_settled_stragglers() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        for settle in ["timeout", "release"] {
            let plan = AdmissionPlan::for_anchored(Path::new("/tmp/straggler"), &[]);
            let guard = tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap();
            let bc = Breadcrumb {
                guard: std::sync::Arc::clone(&guard),
            };
            match settle {
                "timeout" => guard.mark_timeout(),
                _ => guard.release(),
            }
            let err = bc.enter_target(Path::new("/mnt/fresh/data")).unwrap_err();
            assert!(
                matches!(err, TargetHalt::Refused(_)),
                "{settle}: settled straggler must refuse, got {err:?}"
            );
            let books = guard.books.lock().unwrap_or_else(|e| e.into_inner());
            assert!(books.deferred_target.is_none(), "{settle}: stashed");
            drop(books);
            let active = tracker.active.lock().unwrap_or_else(|e| e.into_inner());
            assert!(active.is_empty(), "{settle}: charged {active:?}");
        }
    }

    /// Settled books reject step reports: `report_step` on a
    /// timed-out or released guard returns `Refused` without
    /// touching `hung_prefix` (an `Active` guard records normally).
    #[tokio::test]
    async fn report_step_refuses_settled_books() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        for settle in ["timeout", "release"] {
            let plan = AdmissionPlan::for_anchored(Path::new("/tmp/stepper"), &[]);
            let guard = tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap();
            let bc = Breadcrumb {
                guard: std::sync::Arc::clone(&guard),
            };
            // Active books record.
            bc.report_step(&TracedStep::Prefix(Path::new("/tmp").to_path_buf()))
                .unwrap();
            match settle {
                "timeout" => guard.mark_timeout(),
                _ => guard.release(),
            }
            let err = bc
                .report_step(&TracedStep::Prefix(Path::new("/tmp/other").to_path_buf()))
                .unwrap_err();
            assert!(
                matches!(err, TargetHalt::Refused(_)),
                "{settle}: settled books must refuse, got {err:?}"
            );
            let books = guard.books.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                books.hung_prefix,
                Some(StalledPath::of(Path::new("/tmp"))),
                "{settle}: hung_prefix mutated"
            );
        }
    }

    /// Resumed timed-out walks abort before probing released
    /// domains: a gated walk parked inside `canon_dir_a` past its
    /// deadline, once resumed, refuses at the very next step —
    /// `canon_dir_b` is never probed, blame stays on `canon_dir_a`, and
    /// concurrent `canon_dir_b` validations complete cleanly bounded.
    #[cfg(unix)]
    #[tokio::test]
    async fn resumed_timed_out_walk_aborts_before_released_domains() {
        use std::path::Path;
        let dir = runner_core::test_support::TempDir::new("oci-resume").unwrap();
        let base = crate::mounts::canonical_walk_base(dir.path());
        let canon_dir_a = base.join("scope_a").join("work");
        let canon_dir_b = base.join("scope_b").join("work");
        std::fs::create_dir_all(&canon_dir_a).unwrap();
        std::fs::create_dir_all(&canon_dir_b).unwrap();
        let source = canon_dir_a
            .join("..")
            .join("..")
            .join("scope_b")
            .join("work")
            .join("target");
        let plan = AdmissionPlan::for_anchored(&source, &[]);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        // Barrier: workers park on the `canon_dir_a` prefix; the test
        // releases them only after both timeouts land (books
        // settled, blame live) so exits cannot drain it early.
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Arc::new(std::sync::Mutex::new(release_rx));
        let probed_b = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        for _ in 0..MAX_STALLED_PER_KEY {
            let source = source.clone();
            let release_rx = std::sync::Arc::clone(&release_rx);
            let probed_b = std::sync::Arc::clone(&probed_b);
            let canon_dir_a = canon_dir_a.clone();
            let canon_dir_b = canon_dir_b.clone();
            let err = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_millis(100),
                move |bc| {
                    validate_user_volume_source_traced_gated(
                        &source,
                        |step| {
                            if let TracedStep::Prefix(prefix) = &step {
                                if prefix == &canon_dir_a {
                                    // Recorded while Active, so the
                                    // timeout blames exactly here;
                                    // resumed below, the shared gate
                                    // refuses on settled books.
                                    bc.report_step(&step)?;
                                    let _ = release_rx.lock().unwrap().recv();
                                }
                                if prefix.starts_with(&canon_dir_b) {
                                    probed_b.store(true, std::sync::atomic::Ordering::SeqCst);
                                }
                            }
                            bc.report_step(&step)
                        },
                        |target| bc.enter_target(target),
                        cfg!(windows),
                    )?;
                    Ok::<u32, String>(42)
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        // Both workers parked and blamed; both permits held.
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
        // Blame stayed on `canon_dir_a`: its spelling refuses fast.
        let retry_a = AdmissionPlan::for_anchored(&canon_dir_a, &[]);
        let err = run_keyed_validation_bounded(
            &tracker,
            &retry_a,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        // Same-domain `canon_dir_b` validations stay cleanly bounded:
        // refused fast without spawning while blame is live.
        let lone_b = AdmissionPlan::for_anchored(&canon_dir_b.join("target"), &[]);
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let (tracker, sem, lone_b) = (tracker.clone(), sem.clone(), lone_b.clone());
            tasks.push(tokio::spawn(async move {
                run_keyed_validation_bounded(
                    &tracker,
                    &lone_b,
                    &sem,
                    std::time::Duration::from_secs(5),
                    |_bc| Ok::<u32, String>(42),
                )
                .await
                .unwrap_err()
            }));
        }
        for task in tasks {
            let err = task.await.unwrap();
            assert!(err.contains("stalled"), "{err}");
        }
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
        // Unrelated domains are unaffected by the live blame.
        let elsewhere = AdmissionPlan::for_anchored(Path::new("/opt/elsewhere"), &[]);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &elsewhere,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
        // Release both: each aborts at the very next step and
        // exits; `canon_dir_b` was never probed by either walk.
        release_tx.send(()).unwrap();
        release_tx.send(()).unwrap();
        await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
        assert!(
            !probed_b.load(std::sync::atomic::Ordering::SeqCst),
            "resumed walk probed the released domain"
        );
        // Drained blame recovers fully: `canon_dir_b` completes cleanly.
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let (tracker, sem, lone_b) = (tracker.clone(), sem.clone(), lone_b.clone());
            tasks.push(tokio::spawn(async move {
                run_keyed_validation_bounded(
                    &tracker,
                    &lone_b,
                    &sem,
                    std::time::Duration::from_secs(5),
                    |_bc| Ok::<u32, String>(42),
                )
                .await
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap().unwrap(), 42);
        }
        await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
    }

    /// Fixture for closing-fallback tests: TempDir-backed missing
    /// tail when scratch is allowed, scratch-free fixed path when
    /// TempDir classifies refused (Windows profile TEMP). Caller
    /// holds the TempDir alive.
    fn fallback_fixture(
        tag: &str,
    ) -> (
        Option<runner_core::test_support::TempDir>,
        std::path::PathBuf,
    ) {
        let dir = runner_core::test_support::TempDir::new(tag).unwrap();
        if crate::mounts::temp_scratch_refused_by_policy(dir.path()) {
            let root =
                std::path::PathBuf::from(format!("C:\\runner-missing-{}-x", std::process::id()));
            (None, root.join("deep"))
        } else {
            let base = crate::mounts::canonical_walk_base(dir.path());
            std::fs::create_dir(base.join("existing")).unwrap();
            let source = base.join("existing").join("missing").join("deep");
            (Some(dir), source)
        }
    }

    /// A walk settled mid-flight aborts before the closing fallback
    /// climbs: settling exactly at the checkpoint makes the first
    /// ancestor probe refuse — no `canonicalize` runs past settle.
    #[tokio::test]
    async fn closing_fallback_aborts_once_settled() {
        let (_dir, source) = fallback_fixture("oci-settle-fallback");
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let plan = AdmissionPlan::for_anchored(&source, &[]);
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let guard = tracker
            .admit(std::slice::from_ref(&plan), far)
            .await
            .unwrap();
        let bc = Breadcrumb {
            guard: std::sync::Arc::clone(&guard),
        };
        let settler = std::sync::Arc::clone(&guard);
        let err = validate_user_volume_source_traced_gated(
            &source,
            move |step| {
                let out = bc.report_step(&step);
                if matches!(step, TracedStep::Checkpoint) {
                    settler.mark_timeout();
                }
                out
            },
            |_| Ok(()),
            cfg!(windows),
        )
        .unwrap_err();
        assert!(err.contains("already settled"), "{err}");
        guard.release();
    }

    /// Active closing fallback retries update `hung_prefix` to each
    /// ancestor before probing: the recorded probe sequence matches
    /// the climbed ancestors exactly, and blame lands on the last.
    #[tokio::test]
    async fn closing_fallback_updates_hung_prefix_per_ancestor() {
        let (_dir, source) = fallback_fixture("oci-fallback-blame");
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let plan = AdmissionPlan::for_anchored(&source, &[]);
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let guard = tracker
            .admit(std::slice::from_ref(&plan), far)
            .await
            .unwrap();
        let bc = Breadcrumb {
            guard: std::sync::Arc::clone(&guard),
        };
        let mut probes = Vec::new();
        validate_user_volume_source_traced_gated(
            &source,
            |step| {
                if let TracedStep::AncestorProbe(p) = &step {
                    probes.push(p.clone());
                }
                bc.report_step(&step)
            },
            |_| Ok(()),
            cfg!(windows),
        )
        .unwrap();
        let expected: Vec<std::path::PathBuf> = source
            .ancestors()
            .take(3)
            .map(|p| p.to_path_buf())
            .collect();
        assert_eq!(probes, expected);
        let books = guard.books.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(books.hung_prefix, Some(StalledPath::of(&expected[2])));
        drop(books);
        guard.release();
    }

    /// One mount table is shared, never recopied: plans
    /// discovered in a batch point at the same allocation, and
    /// `enter_target` re-entry (admit books plus deferred plans)
    /// keeps pointing at it too.
    #[tokio::test]
    async fn mount_table_shared_across_plans_and_reentry() {
        use std::path::{Path, PathBuf};
        fn vol(source: &str) -> OciVolume {
            OciVolume {
                source: PathBuf::from(source),
                destination: "/data".to_string(),
                readonly: true,
            }
        }
        // Batch discovery shares one table across plans.
        let plans = discover_volume_plans(&[vol("/opt/a"), vol("/opt/b")]);
        assert_eq!(plans.len(), 2);
        assert!(std::sync::Arc::ptr_eq(&plans[0].mounts, &plans[1].mounts));
        // Re-entry shares it too: admit books plus the deferred
        // target plan all point at the same table.
        let mounts: std::sync::Arc<[SystemMount]> = std::sync::Arc::from([SystemMount {
            mountpoint: "/mnt".to_string(),
            fstype: "ext4".to_string(),
        }]);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let deep = AdmissionPlan::for_anchored_with(
            Path::new("/mnt/dead/x"),
            std::sync::Arc::clone(&mounts),
            false,
            false,
            false,
        );
        let _held = [
            tracker
                .admit(std::slice::from_ref(&deep), far)
                .await
                .unwrap(),
            tracker
                .admit(std::slice::from_ref(&deep), far)
                .await
                .unwrap(),
        ];
        let alias = AdmissionPlan::for_anchored_with(
            Path::new("/tmp/alias-z"),
            std::sync::Arc::clone(&mounts),
            false,
            false,
            false,
        );
        let guard = tracker
            .admit(std::slice::from_ref(&alias), far)
            .await
            .unwrap();
        {
            let books = guard.books.lock().unwrap_or_else(|e| e.into_inner());
            assert!(std::sync::Arc::ptr_eq(&books.mounts, &mounts));
        }
        let bc = Breadcrumb {
            guard: std::sync::Arc::clone(&guard),
        };
        let err = bc.enter_target(Path::new("/mnt/dead/x")).unwrap_err();
        assert!(
            matches!(err, TargetHalt::Deferred),
            "busy target must defer, got {err:?}"
        );
        {
            let books = guard.books.lock().unwrap_or_else(|e| e.into_inner());
            let deferred = books.deferred_target.as_ref().unwrap();
            assert!(std::sync::Arc::ptr_eq(&deferred.mounts, &mounts));
        }
        guard.release();
    }

    /// Checkpoint gate: a walk settled after its last probe still
    /// aborts at the pre-canonicalize checkpoint instead of
    /// finishing — settled stragglers never touch released
    /// domains, even with no prefixes left to report.
    /// On Windows the TempDir file usually lives under the user
    /// profile, so the Windows half pins the lexical profile
    /// refusal then (the walk dies before any step runs); allowed
    /// scratch runs the full settle flow instead.
    #[tokio::test]
    async fn checkpoint_refuses_settled_walk_before_canonicalize() {
        #[cfg(unix)]
        checkpoint_settle_full_walk().await;
        #[cfg(windows)]
        checkpoint_settle_windows().await;
    }

    /// Full settle flow: runs on unix always, and on Windows
    /// whenever TempDir scratch is allowed.
    async fn checkpoint_settle_full_walk() {
        let dir = runner_core::test_support::TempDir::new("oci-checkpoint").unwrap();
        let base = crate::mounts::canonical_walk_base(dir.path());
        let canon_file = base.join("f");
        std::fs::write(&canon_file, b"x").unwrap();
        let plan = AdmissionPlan::for_anchored(&canon_file, &[]);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let guard = tracker
            .admit(std::slice::from_ref(&plan), far)
            .await
            .unwrap();
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let checkpoints = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let worker = std::thread::spawn({
            let guard = std::sync::Arc::clone(&guard);
            let checkpoints = std::sync::Arc::clone(&checkpoints);
            let mut arrived_tx = Some(arrived_tx);
            move || {
                let bc = Breadcrumb { guard };
                validate_user_volume_source_traced_gated(
                    &canon_file,
                    |step| {
                        if matches!(step, TracedStep::Checkpoint) {
                            checkpoints.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        if let TracedStep::Prefix(prefix) = &step {
                            if prefix == &canon_file {
                                bc.report_step(&step).unwrap();
                                if let Some(tx) = arrived_tx.take() {
                                    let _ = tx.send(());
                                }
                                release_rx
                                    .recv_timeout(std::time::Duration::from_secs(10))
                                    .expect("park released");
                                // Resumed past the last probe: skip
                                // re-reporting so the settle is
                                // first observed AT the checkpoint.
                                return Ok(());
                            }
                        }
                        bc.report_step(&step)
                    },
                    |_| Ok(()),
                    cfg!(windows),
                )
            }
        });
        // Parked past the last probe; settle; resume into refusal.
        arrived_rx.await.unwrap();
        guard.mark_timeout();
        release_tx.send(()).unwrap();
        let err = worker.join().unwrap().unwrap_err();
        assert!(err.contains("already settled"), "{err}");
        assert_eq!(checkpoints.load(std::sync::atomic::Ordering::SeqCst), 1);
        guard.release();
    }

    #[cfg(windows)]
    async fn checkpoint_settle_windows() {
        let dir = runner_core::test_support::TempDir::new("oci-checkpoint").unwrap();
        if !crate::mounts::temp_scratch_refused_by_policy(dir.path()) {
            // Allowed scratch: run the full settle flow.
            checkpoint_settle_full_walk().await;
            return;
        }
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        use crate::mounts::check_volume_tree;
        // TempDir scratch lives under the user profile: the
        // exact profile rule fires, and the walk refuses
        // lexically before any step runs.
        let rule = check_volume_tree(&file, &file).unwrap_err();
        assert!(rule.contains("user profiles"), "{rule}");
        let err =
            validate_user_volume_source_traced_gated(&file, |_| Ok(()), |_| Ok(()), cfg!(windows))
                .unwrap_err();
        assert!(err.contains("user profiles"), "{err}");
    }

    /// Fresh unseen aliases into a stalled target refuse fast: 16
    /// sequential `/tmp/a-N -> /mnt/dead/data` validations after
    /// the target stalls each fail closed at the pre-probe gate
    /// with zero extra permits leaked.
    #[cfg(unix)]
    #[tokio::test]
    async fn gated_aliases_into_stalled_target_refuse_fast() {
        use std::path::Path;
        let dir = runner_core::test_support::TempDir::new("oci-alias").unwrap();
        for n in 0..16 {
            let made =
                std::os::unix::fs::symlink("/mnt/dead/data", dir.path().join(format!("a-{n}")))
                    .is_ok();
            if !made {
                eprintln!("no symlink privilege; skipping alias test");
                return;
            }
        }
        fn vol(source: &std::path::Path) -> OciVolume {
            OciVolume {
                source: source.to_path_buf(),
                destination: "/data".to_string(),
                readonly: true,
            }
        }
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        // Stall the target to the cap first.
        let dead = AdmissionPlan::for_anchored(Path::new("/mnt/dead/data"), &[]);
        for _ in 0..MAX_STALLED_PER_KEY {
            let err = run_keyed_validation_bounded(
                &tracker,
                &dead,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    bc.report_prefix(Path::new("/mnt/dead/data"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        let start = std::time::Instant::now();
        for n in 0..16 {
            let err = validate_volumes_with(
                &tracker,
                &sem,
                std::time::Duration::from_secs(30),
                vec![vol(&dir.path().join(format!("a-{n}")))],
                gated_validate_one,
            )
            .await
            .unwrap_err();
            assert!(err.contains("stalled"), "#{n}: {err}");
        }
        // Fast refusals only: far below any hang timescale.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "alias refusals were slow: {:?}",
            start.elapsed()
        );
        // Only the 2 setup workers hold slots: nothing leaked.
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
    }

    /// Concurrent fresh aliases contend without stalling: 16
    /// simultaneous `/tmp/burst-N -> /mnt/dead/data` validations
    /// before any timeout all complete (losers defer and re-run
    /// merged), `/mnt/cache/x` stays green, and every permit
    /// returns. Separate TempDirs per alias keep initial domains
    /// disjoint, so all 16 contend exactly at the target gate.
    #[cfg(unix)]
    #[tokio::test]
    async fn gated_aliases_contend_without_stalling() {
        use std::path::Path;
        let mut dirs = Vec::new();
        for n in 0..16 {
            let dir = runner_core::test_support::TempDir::new("oci-burst").unwrap();
            let made =
                std::os::unix::fs::symlink("/mnt/dead/data", dir.path().join(format!("b-{n}")))
                    .is_ok();
            if !made {
                eprintln!("no symlink privilege; skipping burst test");
                return;
            }
            dirs.push(dir);
        }
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let mut tasks = Vec::new();
        for (n, dir) in dirs.iter().enumerate() {
            let (tracker, sem) = (tracker.clone(), sem.clone());
            let source = dir.path().join(format!("b-{n}"));
            tasks.push(tokio::spawn(async move {
                validate_volumes_with(
                    &tracker,
                    &sem,
                    std::time::Duration::from_secs(30),
                    vec![OciVolume {
                        source,
                        destination: "/data".to_string(),
                        readonly: true,
                    }],
                    |volume: &OciVolume, bc: &Breadcrumb| {
                        let mount = gated_validate_one(volume, bc)?;
                        // Hold the gate open past the burst so
                        // overlap (and the Defer path) is certain.
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        Ok(mount)
                    },
                )
                .await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        // Sibling mount never poisoned by the burst.
        let cache = AdmissionPlan::for_anchored(Path::new("/mnt/cache/x"), &[]);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &cache,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
        await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
    }

    /// Healthy portals all complete through contention: 8
    /// concurrent links into one live target each validate `Ok`
    /// (deferrals re-run merged instead of refusing), with every
    /// permit returned. Spoke TempDirs keep initial domains
    /// disjoint while all eight share the hub target, forcing
    /// target-gate contention.
    #[cfg(unix)]
    #[tokio::test]
    async fn gated_healthy_portals_all_complete() {
        let hub = runner_core::test_support::TempDir::new("oci-hub").unwrap();
        let shared = hub.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let mut spokes = Vec::new();
        for n in 0..8 {
            let dir = runner_core::test_support::TempDir::new("oci-ok").unwrap();
            let made =
                std::os::unix::fs::symlink(&shared, dir.path().join(format!("ok-{n}"))).is_ok();
            if !made {
                eprintln!("no symlink privilege; skipping portals test");
                return;
            }
            spokes.push(dir);
        }
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let mut tasks = Vec::new();
        for (n, dir) in spokes.iter().enumerate() {
            let (tracker, sem) = (tracker.clone(), sem.clone());
            let source = dir.path().join(format!("ok-{n}"));
            tasks.push(tokio::spawn(async move {
                validate_volumes_with(
                    &tracker,
                    &sem,
                    std::time::Duration::from_secs(30),
                    vec![OciVolume {
                        source,
                        destination: "/data".to_string(),
                        readonly: true,
                    }],
                    |volume: &OciVolume, bc: &Breadcrumb| {
                        let mount = gated_validate_one(volume, bc)?;
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        Ok(mount)
                    },
                )
                .await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
    }

    /// Per-path fault isolation: 16 sequential stalled retries on
    /// one dead path fail fast after the cap (2 timeouts, then 14
    /// immediate stalled-prefix refusals that spawn nothing), while
    /// a healthy distinct path succeeds immediately throughout.
    #[tokio::test]
    async fn keyed_validation_isolates_stalled_prefix() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let dead = AdmissionPlan::for_anchored(Path::new("/mnt/dead/x"), &[]);
        let start = std::time::Instant::now();
        for i in 0..16 {
            let err = run_keyed_validation_bounded(
                &tracker,
                &dead,
                &sem,
                std::time::Duration::from_millis(10),
                |_bc| {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            if i < MAX_STALLED_PER_KEY {
                assert!(err.contains("timed out"), "#{i}: {err}");
            } else {
                assert!(err.contains("stalled"), "#{i}: {err}");
            }
        }
        // Two 10ms timeouts plus fourteen ~0ms refusals: far under
        // the 5s a single stall would pin without isolation.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "stalled retries were slow: {:?}",
            start.elapsed()
        );
        // Healthy path unaffected by the saturated dead one.
        let healthy = AdmissionPlan::for_anchored(Path::new("/opt/data/y"), &[]);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &healthy,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
    }

    /// `..`-equivalent spellings share one stall path: alternating
    /// stalls under `/tmp/key0/..` and `/tmp/key1/..` resolve to
    /// the same candidate, trip one cap after 2 threads (not 2 per
    /// spelling), consume exactly those global slots, and leave
    /// `/opt/data` working.
    #[tokio::test]
    async fn keyed_validation_groups_dotdot_spellings() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let plans = [
            AdmissionPlan::for_anchored_with(
                Path::new("/tmp/key0/../../mnt/dead/data"),
                std::sync::Arc::from([]),
                false,
                false,
                false,
            ),
            AdmissionPlan::for_anchored_with(
                Path::new("/tmp/key1/../../mnt/dead/data"),
                std::sync::Arc::from([]),
                false,
                false,
                false,
            ),
        ];
        assert_eq!(plans[0].candidate, plans[1].candidate);
        for (i, plan) in plans.iter().cycle().take(4).enumerate() {
            let err = run_keyed_validation_bounded(
                &tracker,
                plan,
                &sem,
                std::time::Duration::from_millis(10),
                |_bc| {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            // Both spellings feed one cap: 2 timeouts, then stalled.
            if i < MAX_STALLED_PER_KEY {
                assert!(err.contains("timed out"), "#{i}: {err}");
            } else {
                assert!(err.contains("stalled"), "#{i}: {err}");
            }
        }
        // Exactly the 2 hung threads hold global slots — no extras.
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
        // Healthy path works throughout.
        let healthy = AdmissionPlan::for_anchored(Path::new("/opt/data/y"), &[]);
        let ok = run_keyed_validation_bounded(
            &tracker,
            &healthy,
            &sem,
            std::time::Duration::from_secs(5),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
    }

    /// Healthy bursts wait instead of refusing: 8 concurrent
    /// validations on one busy key all pass (each briefly waits its
    /// turn) with no `stalled` verdict anywhere.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn keyed_validation_burst_waits_without_refusal() {
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let plan = AdmissionPlan::for_anchored(std::path::Path::new("/opt/cache"), &[]);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (tracker, sem, plan) = (tracker.clone(), sem.clone(), plan.clone());
            tasks.push(tokio::spawn(async move {
                run_keyed_validation_bounded(
                    &tracker,
                    &plan,
                    &sem,
                    std::time::Duration::from_secs(5),
                    |_bc| {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        Ok::<u32, String>(42)
                    },
                )
                .await
            }));
        }
        for task in tasks {
            let verdict = task.await.unwrap().unwrap();
            assert_eq!(verdict, 42);
        }
    }

    /// Hung traversal spellings blame only the reported hang
    /// point: slow calls under `/mnt/dead/../../tmp/keyN` hang at
    /// `/mnt/dead` (never poisoning `/tmp`), cap at 2 threads, and
    /// leave `/tmp` and `/opt` fully available — verified by global
    /// slot accounting.
    #[tokio::test]
    async fn keyed_validation_attributes_hang_to_breadcrumb() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        // Admission consults every crossed prefix via the trie walk.
        let plan = AdmissionPlan::for_anchored_with(
            Path::new("/mnt/dead/../../tmp/key0"),
            std::sync::Arc::from([]),
            false,
            false,
            false,
        );
        assert_eq!(
            plan.domains,
            vec!["/mnt/dead".to_string(), "/tmp/key0".to_string()]
        );
        for i in 0..8 {
            let err = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    // Simulate hanging at `/mnt/dead` mid-traversal.
                    bc.report_prefix(std::path::Path::new("/mnt/dead"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            if i < MAX_STALLED_PER_KEY {
                assert!(err.contains("timed out"), "#{i}: {err}");
            } else {
                assert!(err.contains("stalled"), "#{i}: {err}");
            }
        }
        // Exactly the 2 hung threads hold global slots.
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
        // `/tmp` was never poisoned: paths resolving there (and only
        // there) still admit and succeed immediately.
        for source in ["/tmp/probe", "/opt/probe"] {
            let probe = AdmissionPlan::for_anchored(Path::new(source), &[]);
            let ok = run_keyed_validation_bounded(
                &tracker,
                &probe,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42);
        }
    }

    /// Intermediate-traversal flood: 8 sequential retries of the
    /// report's spelling, each hanging at `/mnt/dead`, trip the
    /// trie cap after 2 timeouts (6 immediate stalled refusals
    /// that spawn nothing), hold exactly 2 global slots, and leave
    /// both `/tmp` and `/opt` unpoisoned.
    #[tokio::test]
    async fn keyed_validation_covers_intermediate_traversal_root() {
        use std::path::Path;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let plan = AdmissionPlan::for_anchored_with(
            Path::new("/tmp/../mnt/dead/../../opt/data"),
            std::sync::Arc::from([]),
            false,
            false,
            false,
        );
        assert_eq!(
            plan.domains,
            vec![
                "/mnt/dead".to_string(),
                "/opt/data".to_string(),
                "/tmp".to_string()
            ]
        );
        for i in 0..8 {
            let err = run_keyed_validation_bounded(
                &tracker,
                &plan,
                &sem,
                std::time::Duration::from_millis(10),
                |bc| {
                    // Simulate hanging at `/mnt/dead` mid-traversal.
                    bc.report_prefix(std::path::Path::new("/mnt/dead"));
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    Ok::<(), String>(())
                },
            )
            .await
            .unwrap_err();
            if i < MAX_STALLED_PER_KEY {
                assert!(err.contains("timed out"), "#{i}: {err}");
            } else {
                assert!(err.contains("stalled"), "#{i}: {err}");
            }
        }
        // Exactly the 2 hung threads hold global slots.
        await_permits(&sem, MAX_TOTAL_INFLIGHT - 2).await;
        // Neither endpoint was poisoned: paths resolving there (and
        // only there) still admit and succeed immediately.
        for source in ["/tmp/probe", "/opt/probe"] {
            let probe = AdmissionPlan::for_anchored(Path::new(source), &[]);
            let ok = run_keyed_validation_bounded(
                &tracker,
                &probe,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap();
            assert_eq!(ok, 42);
        }
    }

    /// Admission waits count against the total budget: with both
    /// slots held until 200ms in, a 250ms call is admitted late and
    /// its spawn gets only the ~50ms remainder — the whole call
    /// resolves at the deadline, not deadline-plus-timeout.
    #[tokio::test]
    async fn keyed_validation_spawn_honors_remaining_budget() {
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let plan = AdmissionPlan::for_anchored(std::path::Path::new("/busy/x"), &[]);
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let held = [
            tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap(),
            tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap(),
        ];
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            held[0].release();
            held[1].release();
        });
        let start = std::time::Instant::now();
        let err = run_keyed_validation_bounded(
            &tracker,
            &plan,
            &sem,
            std::time::Duration::from_millis(250),
            |_bc| {
                std::thread::sleep(std::time::Duration::from_secs(5));
                Ok::<(), String>(())
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("timed out after"), "{err}");
        // Admitted at ~200ms with ~50ms left: resolves at the
        // deadline. A full fresh timeout would land near 450ms.
        assert!(
            start.elapsed() < std::time::Duration::from_millis(400),
            "budget not shared: {:?}",
            start.elapsed()
        );
    }

    /// Admission waits bounded by the deadline expire fail-closed
    /// when no slot frees: hold both slots directly, then watch a
    /// third admission time out waiting (without spawning).
    #[tokio::test]
    async fn keyed_admission_deadline_expires_fail_closed() {
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let plan = AdmissionPlan::for_anchored(std::path::Path::new("/busy/x"), &[]);
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let _held = [
            tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap(),
            tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap(),
        ];
        let start = std::time::Instant::now();
        let err = tracker
            .admit(
                std::slice::from_ref(&plan),
                std::time::Instant::now() + std::time::Duration::from_millis(50),
            )
            .await
            .unwrap_err();
        assert!(err.contains("timed out waiting"), "{err}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "wait exceeded its deadline: {:?}",
            start.elapsed()
        );
    }

    /// Deep-path admission stays linear: `/tmp/` + 10,000 `a/`
    /// segments derive one domain and admit promptly (a quadratic
    /// re-resolve loop would grind through ~50M clones here).
    /// Generous bound — a smoke against pathological blowup, not a
    /// strict perf gate.
    #[tokio::test]
    async fn keyed_validation_admits_deep_path_linearly() {
        let mut deep = String::from("/tmp/");
        for _ in 0..10_000 {
            deep.push_str("a/");
        }
        deep.push('x');
        let start = std::time::Instant::now();
        let plan = AdmissionPlan::for_anchored(std::path::Path::new(&deep), &[]);
        let derivation = start.elapsed();
        assert_eq!(plan.domains, vec!["/tmp/a".to_string()]);
        assert!(
            derivation < std::time::Duration::from_secs(10),
            "derivation blew up: {derivation:?}"
        );
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let ok = run_keyed_validation_bounded(
            &tracker,
            &plan,
            &sem,
            std::time::Duration::from_secs(30),
            |_bc| Ok::<u32, String>(42),
        )
        .await
        .unwrap();
        assert_eq!(ok, 42);
    }

    /// Post-derivation budget expiry fails closed BEFORE
    /// admission: a zero budget refuses without admitting or
    /// spawning (the pool stays fully available) — even with the
    /// target domains at capacity, where consulting admission
    /// would report "timed out waiting" instead.
    #[tokio::test]
    async fn keyed_validation_expired_budget_refuses_without_spawning() {
        fn vol(source: &str) -> OciVolume {
            OciVolume {
                source: PathBuf::from(source),
                destination: "/data".to_string(),
                readonly: true,
            }
        }
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        // Saturate the target domains: any admission attempt would
        // wait and report "timed out waiting", never "exhausted".
        let plan =
            AdmissionPlan::for_anchored(std::path::Path::new("/opt/data"), &read_mount_table());
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let _held = [
            tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap(),
            tracker
                .admit(std::slice::from_ref(&plan), far)
                .await
                .unwrap(),
        ];
        let err = validate_volumes_with(
            &tracker,
            &sem,
            std::time::Duration::ZERO,
            vec![vol("/opt/data")],
            |_, _| {
                Ok::<OciMount, String>(OciMount {
                    destination: "/data".to_string(),
                    mount_type: None,
                    source: None,
                    options: Vec::new(),
                })
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("budget exhausted"), "{err}");
        await_permits(&sem, MAX_TOTAL_INFLIGHT).await;
    }

    #[test]
    fn anchor_source_with_cwd_pins_mapping() {
        use std::path::PathBuf;
        // Relative sources anchor; absolute pass through untouched.
        assert_eq!(
            anchor_source_with_cwd(Path::new("x"), Path::new("/srv")),
            PathBuf::from("/srv/x")
        );
        assert_eq!(
            anchor_source_with_cwd(Path::new("x"), Path::new("C:\\Jobs")),
            PathBuf::from("C:\\Jobs/x")
        );
        assert_eq!(
            anchor_source_with_cwd(Path::new("/abs/x"), Path::new("/srv")),
            PathBuf::from("/abs/x")
        );
        // Anchored plans resolve under the same root.
        let plan = AdmissionPlan::for_anchored(
            &anchor_source_with_cwd(Path::new("q"), Path::new("/srv")),
            &[],
        );
        assert_eq!(plan.domains, vec!["/srv/q".to_string()]);
    }

    /// Relative volumes consult their cwd-anchored path: stalling
    /// exactly that path (computed from the live cwd, so the test
    /// holds on any host — and provably differs from the raw
    /// relative plan) makes a relative launch refuse stalled-fast,
    /// while an unrelated stalled path leaves it admitted.
    #[tokio::test]
    async fn anchored_relative_keys_gate_admission() {
        use std::path::PathBuf;
        fn vol(source: &str) -> OciVolume {
            OciVolume {
                source: PathBuf::from(source),
                destination: "/data".to_string(),
                readonly: true,
            }
        }
        async fn stall(
            tracker: &std::sync::Arc<KeyTracker>,
            sem: &std::sync::Arc<tokio::sync::Semaphore>,
            plan: &AdmissionPlan,
        ) {
            for _ in 0..MAX_STALLED_PER_KEY {
                let err = run_keyed_validation_bounded(
                    tracker,
                    plan,
                    sem,
                    std::time::Duration::from_millis(10),
                    |_bc| {
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        Ok::<(), String>(())
                    },
                )
                .await
                .unwrap_err();
                assert!(err.contains("timed out"), "{err}");
            }
        }
        // The anchored plan never equals the raw relative plan
        // (absolute vs relative spelling), so this test bites if
        // anchoring regresses.
        let anchored = AdmissionPlan::for_anchored(&anchor_source(Path::new("probe/x")), &[]);
        let raw = AdmissionPlan::for_anchored(Path::new("probe/x"), &[]);
        assert_ne!(anchored.domains, raw.domains);
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        stall(&tracker, &sem, &anchored).await;
        let err = validate_volumes_with(
            &tracker,
            &sem,
            std::time::Duration::from_secs(5),
            vec![vol("probe/x")],
            |_, _| {
                Ok::<OciMount, String>(OciMount {
                    destination: "/data".to_string(),
                    mount_type: None,
                    source: None,
                    options: Vec::new(),
                })
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");

        // Sanity: a stalled unrelated path does not gate relatives.
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let unrelated = AdmissionPlan::for_anchored(Path::new("/nope/x"), &[]);
        stall(&tracker, &sem, &unrelated).await;
        let mounts = validate_volumes_with(
            &tracker,
            &sem,
            std::time::Duration::from_secs(5),
            vec![vol("probe/x")],
            |_, _| {
                Ok::<OciMount, String>(OciMount {
                    destination: "/data".to_string(),
                    mount_type: None,
                    source: None,
                    options: Vec::new(),
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(mounts.len(), 1);
    }

    /// Mixed launches isolate per volume: hung mixed launches in
    /// both orders never retain healthy companion keys, so
    /// healthy-only launches keep working cleanly afterwards.
    #[tokio::test]
    async fn keyed_volumes_isolate_hung_companions() {
        let _disc_lock = DISCOVERY_TEST_MUTEX.lock().await;
        use std::path::PathBuf;
        fn vol(source: &str) -> OciVolume {
            OciVolume {
                source: PathBuf::from(source),
                destination: "/data".to_string(),
                readonly: true,
            }
        }
        // Simulated validator: `/mnt/dead` hangs, everything else
        // answers at once.
        let slow = |volume: &OciVolume, _bc: &Breadcrumb| -> Result<OciMount, String> {
            if volume.source.starts_with("/mnt/dead") {
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
            Ok(OciMount {
                destination: volume.destination.clone(),
                mount_type: None,
                source: Some(volume.source.display().to_string()),
                options: Vec::new(),
            })
        };
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TOTAL_INFLIGHT));
        let budget = std::time::Duration::from_millis(50);
        // Dead-first order twice: each hangs only its own key.
        for _ in 0..2 {
            let err = validate_volumes_with(
                &tracker,
                &sem,
                budget,
                vec![vol("/mnt/dead/a"), vol("/opt/cache")],
                slow,
            )
            .await
            .unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
        // Healthy-first order: `/opt/cache` validates and drops
        // before the dead volume refuses immediately (cap held).
        let err = validate_volumes_with(
            &tracker,
            &sem,
            budget,
            vec![vol("/opt/cache"), vol("/mnt/dead/a")],
            slow,
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        // A sibling lookup inside the SAME failed mount domain IS
        // capped by it: `/mnt/dead/b` refuses stalled-fast instead
        // of spawning another worker on the dead mount (failed-mount
        // bound; siblings on other mounts stay isolated).
        let err = validate_volumes_with(&tracker, &sem, budget, vec![vol("/mnt/dead/b")], slow)
            .await
            .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        // Healthy-only launches work cleanly throughout and after.
        let mounts = validate_volumes_with(&tracker, &sem, budget, vec![vol("/opt/cache")], slow)
            .await
            .unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].destination, "/data");
    }

    /// The zero-I/O lexical gate fires before admission, walks,
    /// and spawns: with a zero-permit pool (where any spawn path
    /// would report saturation), a UNC volume still refuses with
    /// its namespace verdict — proving no worker, breadcrumb stat,
    /// or dial was ever attempted.
    #[tokio::test]
    async fn lexical_gate_refuses_unc_before_spawn() {
        use std::path::PathBuf;
        let tracker = std::sync::Arc::new(KeyTracker::default());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let err = validate_volumes_with(
            &tracker,
            &sem,
            std::time::Duration::from_secs(5),
            vec![OciVolume {
                source: PathBuf::from("\\\\attacker\\share\\x"),
                destination: "/data".to_string(),
                readonly: true,
            }],
            |_, _| unreachable!("lexical gate must refuse before validation"),
        )
        .await
        .unwrap_err();
        assert!(err.contains("UNC/device paths"), "{err}");
        assert_eq!(sem.available_permits(), 0);
    }

    #[tokio::test]
    async fn bounded_volumes_accept_and_reject_like_sync() {
        use std::path::PathBuf;
        // Valid volumes assemble mounts in order.
        let mounts = validate_volumes_bounded(vec![OciVolume {
            source: PathBuf::from("/opt/data"),
            destination: "/data".to_string(),
            readonly: true,
        }])
        .await
        .unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].destination, "/data");
        // Sensitive sources fail closed with the same verdict.
        let err = validate_volumes_bounded(vec![OciVolume {
            source: PathBuf::from("/home/dev/data"),
            destination: "/data".to_string(),
            readonly: true,
        }])
        .await
        .unwrap_err();
        assert!(err.contains("never mounted"), "{err}");
    }

    fn machine_spec() -> OciBundleSpec {
        OciBundleSpec::new(vec!["/init".to_string()], Vec::new())
    }

    #[test]
    fn bundle_defaults_stay_unprivileged() {
        let spec = machine_spec();
        assert!(spec.root.readonly);
        assert!(spec.process.no_new_privileges);
        assert_eq!(spec.linux.uid_mappings.len(), 1);
        assert_eq!(spec.linux.uid_mappings[0].size, 1);
        assert_eq!(spec.linux.gid_mappings.len(), 1);
        assert_eq!(spec.linux.gid_mappings[0].size, 1);
    }

    #[test]
    fn userns_root_mapping_applies_validated_ranges() {
        let spec = machine_spec()
            .with_userns_root_mapping(100000, 200000, 65536)
            .unwrap();
        assert_eq!(
            spec.linux.uid_mappings,
            vec![OciIdMapping {
                container_id: 0,
                host_id: 100000,
                size: 65536,
            }]
        );
        assert_eq!(
            spec.linux.gid_mappings,
            vec![OciIdMapping {
                container_id: 0,
                host_id: 200000,
                size: 65536,
            }]
        );
        // Unrelated defaults are untouched.
        assert!(spec.root.readonly);
        assert!(spec.process.no_new_privileges);
    }

    #[test]
    fn userns_root_mapping_accepts_equal_subuid_subgid_ranges() {
        // UID and GID are independent ID spaces: standard Linux
        // /etc/subuid + /etc/subgid share 100000:65536.
        for (uid_start, gid_start) in [(100000, 100000), (100000, 100050), (200000, 100000)] {
            let spec = machine_spec()
                .with_userns_root_mapping(uid_start, gid_start, 65536)
                .unwrap();
            assert_eq!(spec.linux.uid_mappings[0].host_id, uid_start);
            assert_eq!(spec.linux.gid_mappings[0].host_id, gid_start);
        }
    }

    #[test]
    fn userns_root_mapping_refuses_privileged_and_bad_ranges() {
        // Host 0 and unprivileged-looking starts.
        assert!(machine_spec()
            .with_userns_root_mapping(0, 200000, 100)
            .is_err());
        assert!(machine_spec()
            .with_userns_root_mapping(100000, 0, 100)
            .is_err());
        assert!(machine_spec()
            .with_userns_root_mapping(999, 200000, 100)
            .is_err());
        assert!(machine_spec()
            .with_userns_root_mapping(100000, 999, 100)
            .is_err());
        // Empty and overflowing ranges.
        assert!(machine_spec()
            .with_userns_root_mapping(100000, 200000, 0)
            .is_err());
        assert!(machine_spec()
            .with_userns_root_mapping(u32::MAX - 10, 200000, 100)
            .is_err());
        assert!(machine_spec()
            .with_userns_root_mapping(100000, u32::MAX - 10, 100)
            .is_err());
    }

    #[test]
    fn writable_persistent_rootfs_refuses_sensitive_and_symlinks() {
        let dir = runner_core::test_support::TempDir::new("oci-machine-rootfs").unwrap();
        let rootfs = dir.path().join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        let spec = machine_spec()
            .with_writable_persistent_rootfs(&rootfs)
            .unwrap();
        assert!(!spec.root.readonly);
        assert_eq!(spec.root.path, rootfs.to_string_lossy());

        // Missing dir, sensitive host path, and symlink all refuse.
        assert!(machine_spec()
            .with_writable_persistent_rootfs(&dir.path().join("ghost"))
            .is_err());
        assert!(machine_spec()
            .with_writable_persistent_rootfs(Path::new("/home/dev/data"))
            .is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&rootfs, &link).unwrap();
            assert!(machine_spec()
                .with_writable_persistent_rootfs(&link)
                .is_err());
        }
    }

    #[test]
    fn service_runtime_mounts_add_capped_tmpfs() {
        let spec = machine_spec().with_service_runtime_mounts(64).unwrap();
        for destination in ["/run", "/tmp"] {
            let mount = spec
                .mounts
                .iter()
                .find(|mount| mount.destination == destination)
                .unwrap_or_else(|| panic!("missing {destination} mount"));
            assert_eq!(mount.mount_type.as_deref(), Some("tmpfs"));
            assert!(mount.options.iter().any(|o| o == "nosuid"), "{mount:?}");
            assert!(mount.options.iter().any(|o| o == "nodev"), "{mount:?}");
            assert!(mount.options.iter().any(|o| o == "size=64M"), "{mount:?}");
        }
        let tmp = spec
            .mounts
            .iter()
            .find(|mount| mount.destination == "/tmp")
            .unwrap();
        assert!(tmp.options.iter().any(|o| o == "noexec"), "{tmp:?}");
        assert!(machine_spec().with_service_runtime_mounts(0).is_err());
    }
}

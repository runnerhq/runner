//! OCI container tier: host runtime probing, v1.0.2 bundle
//! generation, rootless execution, and daemonless registry pulls
//! ([`registry`] resolves references to verified layer descriptors).

pub mod cache;
pub mod download;
pub mod gc;
pub mod pull;
pub mod registry;
pub mod snapshot;
pub mod unpack;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::mounts::{
    validate_no_sensitive_mount, validate_user_volume_source_lexical,
    validate_user_volume_source_traced, TracedStep,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciLinuxCpu {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciLinuxMemory {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciLinuxResources {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<OciLinuxCpu>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<OciLinuxMemory>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OciLinux {
    pub namespaces: Vec<OciNamespace>,
    #[serde(rename = "uidMappings", default, skip_serializing_if = "Vec::is_empty")]
    pub uid_mappings: Vec<OciIdMapping>,
    #[serde(rename = "gidMappings", default, skip_serializing_if = "Vec::is_empty")]
    pub gid_mappings: Vec<OciIdMapping>,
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
                resources: None,
            },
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
        mut self,
        source: &Path,
        destination: &str,
        readonly: bool,
        on_step: F,
    ) -> Result<Self, String>
    where
        F: FnMut(TracedStep),
    {
        validate_user_volume_source_traced(source, on_step)?;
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
        self.linux.resources = Some(OciLinuxResources {
            cpu: Some(OciLinuxCpu {
                weight: Some(cpu_weight),
            }),
            memory: Some(OciLinuxMemory {
                limit: Some(memory_max_bytes as i64),
            }),
        });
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

/// Runtime CLI argv for one bundle: standalone runtimes share the
/// `run --bundle <dir> <id>` shape (unknown override binaries are
/// assumed compatible); engine CLIs (`podman`/`docker`) manage their
/// own storage and fail closed with a deferral diagnostic.
fn runtime_argv(runtime: &Path, bundle: &Path, id: &str) -> Result<Vec<String>, String> {
    if let Some(stem) = runtime.file_stem().and_then(|stem| stem.to_str()) {
        if stem == "podman" || stem == "docker" {
            return Err(format!(
                "OCI runtime '{stem}' is a container engine: engines manage their own image storage and are not dispatched yet; override [sandbox.container] runtime_path with crun/runc/youki"
            ));
        }
    }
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
    let dir = parent.join(id);
    validate_no_sensitive_mount(&[&dir])?;
    std::fs::create_dir_all(dir.join("rootfs"))
        .map_err(|e| format!("cannot stage container bundle {}: {e}", dir.display()))?;
    let config = spec
        .to_json()
        .and_then(|json| serde_json::to_string_pretty(&json).map_err(|e| e.to_string()))
        .map_err(|e| format!("cannot encode bundle spec: {e}"))?;
    std::fs::write(dir.join("config.json"), config)
        .map_err(|e| format!("cannot write bundle config {}: {e}", dir.display()))?;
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
        let delete = tokio::process::Command::new(&self.runtime)
            .args(["delete", "--force", self.id.as_str()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .status();
        let _ = tokio::time::timeout(TEARDOWN_TIMEOUT, delete).await;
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
            let kill = tokio::process::Command::new(runtime)
                .args(["kill", id, "KILL"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .status();
            let _ = tokio::time::timeout(TIMEOUT_GRACE, kill).await;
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
}

impl Default for ContainerLaunch {
    fn default() -> Self {
        Self {
            runtime_override: None,
            command: Vec::new(),
            timeout: std::time::Duration::from_secs(60),
            volumes: Vec::new(),
            network_egress_filtering: false,
            image: String::new(),
            no_network: false,
            env: None,
            auto_pull: false,
            layer_cache_dir: None,
            gc_policy: None,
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

/// Process-wide per-prefix stall tracker (see [`MAX_STALLED_PER_KEY`]).
static KEY_TRACKER: std::sync::LazyLock<std::sync::Arc<KeyTracker>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(KeyTracker::default()));

/// Process-wide stall tracker: transient `active` counts per
/// mount fault domain plus exact-path `stalled` counts in a
/// prefix trie. Lock discipline: books is outermost-or-alone;
/// `stalled` nests inside nothing and `active` nests only under
/// `stalled` in [`admit`](KeyTracker::admit) (brief, never across
/// an await); every other path takes each lock in its own scope.
/// No mutex is ever held across an await.
#[derive(Debug, Default)]
struct KeyTracker {
    active: std::sync::Mutex<std::collections::HashMap<String, usize>>,
    stalled: std::sync::Mutex<StalledTrie>,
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
    Stalled(Vec<StalledPath>),
    Released,
}

/// Per-call books: attribution mode, the candidate's full
/// resolved path (fail-closed blame when a hang reports nothing),
/// and the thread's live report (hang point + traversed links).
#[derive(Debug)]
struct CallBooks {
    mode: BooksMode,
    candidate: StalledPath,
    hung_prefix: Option<StalledPath>,
    traversed_links: Vec<StalledPath>,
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
    fn report_prefix(&self, path: &Path) {
        let hung = StalledPath::of(path);
        self.guard
            .books
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .hung_prefix = Some(hung);
    }

    /// Traced-walk report: a symlink being traversed (accumulates —
    /// retries of the link spelling stall alike).
    fn report_link(&self, path: &Path) {
        let link = StalledPath::of(path);
        self.guard
            .books
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .traversed_links
            .push(link);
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
    /// the books to `Stalled`, blamed on the reported hang point
    /// plus traversed links — or, when the thread reported nothing,
    /// on the candidate's own full path (an unattributed hang
    /// stalls its exact spelling, never siblings). Nop when the
    /// thread already released (completion won the timeout race).
    fn mark_timeout(&self) {
        let mut books = self.books.lock().unwrap_or_else(|e| e.into_inner());
        let mode = std::mem::replace(&mut books.mode, BooksMode::Released);
        let BooksMode::Active(domains) = mode else {
            books.mode = mode;
            return;
        };
        let mut blamed: Vec<StalledPath> = books.traversed_links.clone();
        if let Some(hung) = books.hung_prefix.clone() {
            blamed.push(hung);
        }
        if blamed.is_empty() {
            blamed.push(books.candidate.clone());
        }
        {
            let mut active = self
                .tracker
                .active
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for domain in &domains {
                KeyTracker::dec_active(&mut active, domain);
            }
        }
        {
            let mut stalled = self
                .tracker
                .stalled
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for path in &blamed {
                stalled.insert(path);
            }
        }
        books.mode = BooksMode::Stalled(blamed);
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
            BooksMode::Stalled(paths) => {
                let mut stalled = self
                    .tracker
                    .stalled
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for path in &paths {
                    stalled.remove(path);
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

    /// Admit one call under `plan`, all or nothing: any traversed
    /// trie prefix with `stalled >= cap` refuses immediately (0ms,
    /// no thread); domains merely at `active` capacity wait for a
    /// release, bounded by `deadline`. The trie check and the
    /// capacity charge hold both locks together so a stall landing
    /// between them cannot slip an admission through.
    async fn admit(
        self: &std::sync::Arc<Self>,
        plan: &AdmissionPlan,
        deadline: std::time::Instant,
    ) -> Result<std::sync::Arc<CallGuard>, String> {
        loop {
            // Pin the waiter BEFORE checking: a release landing
            // between the check and the wait must still wake us
            // (`notify_waiters` only reaches currently pinned
            // waiters — an unpinned check-then-wait would silently
            // sleep through it until the deadline).
            let notified = self.notify.notified();
            {
                let trie = self.stalled.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(blame) = trie.check(&plan.prefix, &plan.parts, plan.rooted) {
                    return Err(format!(
                        "volume validation stalled for prefix '{blame}'; refusing to launch"
                    ));
                }
                let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
                let ready = plan
                    .domains
                    .iter()
                    .all(|d| active.get(d).copied().unwrap_or(0) < MAX_STALLED_PER_KEY);
                if ready {
                    for domain in &plan.domains {
                        *active.entry(domain.clone()).or_default() += 1;
                    }
                    return Ok(std::sync::Arc::new(CallGuard {
                        tracker: std::sync::Arc::clone(self),
                        books: std::sync::Mutex::new(CallBooks {
                            mode: BooksMode::Active(plan.domains.clone()),
                            candidate: plan.candidate.clone(),
                            hung_prefix: None,
                            traversed_links: Vec::new(),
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
                    plan.domains.join(", ")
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
/// skip). Pure string surgery — identical on every host.
fn split_key_parts(source: &Path) -> (KeyPrefix, Vec<String>) {
    let folded = source
        .as_os_str()
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    let bytes = folded.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = bytes[0] as char;
        let parts = folded[2..]
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .map(str::to_string)
            .collect();
        return (KeyPrefix::Drive(drive), parts);
    }
    let (prefix, rest) = if let Some(rest) = folded.strip_prefix("//") {
        (KeyPrefix::Unc, rest)
    } else if let Some(rest) = folded.strip_prefix('/') {
        (KeyPrefix::Root, rest)
    } else {
        (KeyPrefix::Relative, folded.as_str())
    };
    let parts = rest
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .map(str::to_string)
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

impl StalledTrie {
    /// Check every traversed prefix of raw `parts` in one O(N)
    /// cursor walk (`..` pops the cursor stack, rooted climbs
    /// clamp): `Some(blame)` on the first prefix with `stalled >=
    /// MAX_STALLED_PER_KEY`, else `None`. Both scratch stacks are
    /// pre-sized — zero heap allocations per segment on the clean
    /// path (blame formats only on a hit).
    fn check(&self, prefix: &KeyPrefix, parts: &[String], rooted: bool) -> Option<String> {
        let base = self.roots.get(prefix)?;
        if base.stalled >= MAX_STALLED_PER_KEY {
            return Some(format_stalled_path(prefix, &[] as &[String]));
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
            let parent = cursors.last().copied().flatten().unwrap_or(base);
            let child = parent.children.get(part.as_str());
            if child.is_some_and(|n| n.stalled >= MAX_STALLED_PER_KEY) {
                let mut blamed: Vec<&str> = stack.clone();
                blamed.push(part.as_str());
                return Some(format_stalled_path(prefix, &blamed));
            }
            stack.push(part.as_str());
            cursors.push(child);
        }
        None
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

/// Unescape one mountinfo field (`\040` → space, `\011` → tab,
/// `\012` → newline, `\134` → backslash).
fn unescape_mountinfo(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let code: String = chars.by_ref().take(3).collect();
        match code.as_str() {
            "040" => out.push(' '),
            "011" => out.push('\t'),
            "012" => out.push('\n'),
            "134" => out.push('\\'),
            _ => {
                out.push('\\');
                out.push_str(&code);
            }
        }
    }
    out
}

/// Parse `/proc/self/mountinfo` text into (mountpoint, fstype)
/// pairs. Pure and table-tested; malformed lines are skipped.
/// Field 5 is the mountpoint (never a literal space — always
/// octal-escaped); the fstype follows the standalone `-` field.
fn parse_mountinfo(text: &str) -> Vec<SystemMount> {
    let mut mounts = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let dash = fields[6..].iter().position(|f| *f == "-");
        let Some(offset) = dash else { continue };
        let fstype = match fields.get(6 + offset + 1) {
            Some(fstype) => fstype.to_string(),
            None => continue,
        };
        mounts.push(SystemMount {
            mountpoint: unescape_mountinfo(fields[4]),
            fstype,
        });
    }
    mounts
}

/// Virtual fstypes share the kernel's fate, never a disk's: they
/// never name a fault domain.
fn is_virtual_fstype(fstype: &str) -> bool {
    matches!(fstype, "tmpfs" | "devtmpfs" | "proc" | "sysfs" | "cgroup2")
}

/// Anchor mountpoints that never name a fault domain (`/` would
/// match everything; the rest are virtual or shared scratch).
fn is_skipped_mountpoint(mountpoint: &str) -> bool {
    matches!(mountpoint, "/" | "/tmp" | "/proc" | "/sys" | "/dev")
}

/// Live mount table on Linux (`/proc/self/mountinfo` — a pure
/// in-kernel procfs read, zero NFS RPCs). Empty when unreadable
/// (macOS, Windows, bare containers): callers fall back to
/// depth-2 segments.
fn read_mount_table() -> Vec<SystemMount> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|text| parse_mountinfo(&text))
        .unwrap_or_default()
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

/// Fault domain for one resolved stack: the longest non-virtual
/// mountpoint prefixing it on Linux Root paths, else the
/// depth-2 fallback. `None` for an empty stack (bare floors emit
/// nothing while deeper domains exist).
fn domain_for_stack(prefix: &KeyPrefix, stack: &[&str], mounts: &[SystemMount]) -> Option<String> {
    if stack.is_empty() {
        return None;
    }
    if matches!(prefix, KeyPrefix::Root) {
        let path = format!("/{}", stack.join("/"));
        let mut best: Option<&str> = None;
        for mount in mounts {
            if is_virtual_fstype(&mount.fstype) || is_skipped_mountpoint(&mount.mountpoint) {
                continue;
            }
            let mp = mount.mountpoint.as_str();
            let matches =
                path.len() > mp.len() && path.starts_with(mp) && path.as_bytes()[mp.len()] == b'/'
                    || path == mp;
            if matches && best.is_none_or(|b: &str| mp.len() > b.len()) {
                best = Some(mp);
            }
        }
        if let Some(mp) = best {
            return Some(mp.to_string());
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
/// stays there).
fn emit_active_domains(
    prefix: &KeyPrefix,
    parts: &[String],
    mounts: &[SystemMount],
) -> Vec<String> {
    use std::collections::BTreeSet;
    let rooted = !matches!(prefix, KeyPrefix::Relative);
    let mut domains = BTreeSet::new();
    let mut stack: Vec<&str> = Vec::new();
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
            } else if !rooted {
                stack.push("..");
            }
            prev_was_descent = false;
        } else {
            stack.push(part.as_str());
            prev_was_descent = true;
        }
    }
    if let Some(domain) = domain_for_stack(prefix, &stack, mounts) {
        domains.insert(domain);
    }
    if domains.is_empty() {
        domains.insert(prefix_floor(prefix));
    }
    domains.into_iter().collect()
}

/// One admission request: raw parts for the O(N) trie cursor
/// walk plus pre-derived fault domains (derived once, consulted
/// on every loop pass) and the full resolved candidate (the
/// fail-closed blame when a hang reports nothing).
#[derive(Debug, Clone)]
struct AdmissionPlan {
    prefix: KeyPrefix,
    parts: Vec<String>,
    rooted: bool,
    domains: Vec<String>,
    candidate: StalledPath,
}

impl AdmissionPlan {
    /// Plan from a live source: anchored at the cwd, domains from
    /// the live mount table.
    fn for_source(source: &Path) -> Self {
        Self::for_anchored(&anchor_source(source), &read_mount_table())
    }

    /// Hermetic core over an already-anchored path: explicit mount
    /// table (no `/proc` read, no cwd join), so domain tests pin
    /// the fallback exactly on every host.
    fn for_anchored(anchored: &Path, mounts: &[SystemMount]) -> Self {
        let (prefix, parts) = split_key_parts(anchored);
        let rooted = !matches!(prefix, KeyPrefix::Relative);
        let mut domains = emit_active_domains(&prefix, &parts, mounts);
        domains.sort();
        domains.dedup();
        let candidate = StalledPath {
            prefix,
            components: resolve_key_components(&parts, rooted),
        };
        Self {
            prefix,
            parts,
            rooted,
            domains,
            candidate,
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
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("runner-vol-validate".into())
        .spawn(move || {
            let _permit = permit;
            let _ = tx.send(f());
        })
        .map_err(|e| format!("volume validation failed to spawn: {e}"))?;
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(result)) => Ok(BoundedOutcome::Completed(result)),
        Ok(Err(_)) => Ok(BoundedOutcome::WorkerDropped),
        Err(_) => Ok(BoundedOutcome::TimedOut),
    }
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
    F: FnOnce(Breadcrumb) -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    let deadline = std::time::Instant::now() + timeout;
    let guard = tracker.admit(plan, deadline).await?;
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
        BoundedOutcome::Completed(result) => result,
        BoundedOutcome::WorkerDropped => {
            Err("volume validation failed: worker dropped".to_string())
        }
        BoundedOutcome::TimedOut => {
            guard.mark_timeout();
            Err(format!(
                "volume validation timed out after {}s; refusing to launch",
                timeout.as_secs()
            ))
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
    F: Fn(&OciVolume, &Breadcrumb) -> Result<OciMount, String> + Clone + Send + 'static,
{
    let deadline = std::time::Instant::now() + timeout;
    let mut mounts = Vec::with_capacity(volumes.len());
    for volume in &volumes {
        // Zero-I/O gate first: hostile spellings (notably UNC)
        // refuse here, before admission, traced walks, thread
        // spawns, or anything that could dial.
        validate_user_volume_source_lexical(&volume.source)?;
        let plan = AdmissionPlan::for_source(&volume.source);
        // AFTER plan derivation: time spent deriving counts against
        // the budget, and an exhausted budget fails fast without
        // admitting or spawning.
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("volume validation budget exhausted; refusing to launch".to_string());
        }
        let validate_one = validate_one.clone();
        let volume = volume.clone();
        let mount =
            run_keyed_validation_bounded(tracker, &plan, semaphore, remaining, move |breadcrumb| {
                validate_one(&volume, &breadcrumb)
            })
            .await?;
        mounts.push(mount);
    }
    Ok(mounts)
}

/// Validate bind volumes off the executor: `with_mount_traced`
/// runs per volume on a scratch spec (mount assembly is
/// command/env-independent), reporting each probed prefix and
/// traversed link to the validation breadcrumb; mounts merge in
/// order.
async fn validate_volumes_bounded(volumes: Vec<OciVolume>) -> Result<Vec<OciMount>, String> {
    validate_volumes_with(
        &KEY_TRACKER,
        &VALIDATION_SEMAPHORE,
        VOLUME_VALIDATE_TIMEOUT,
        volumes,
        |volume, breadcrumb| {
            let mut spec = OciBundleSpec::new(Vec::new(), Vec::new()).with_mount_traced(
                &volume.source,
                &volume.destination,
                volume.readonly,
                |step| match step {
                    TracedStep::Prefix(prefix) => breadcrumb.report_prefix(&prefix),
                    TracedStep::Link(link) => breadcrumb.report_link(&link),
                },
            )?;
            spec.mounts
                .pop()
                .ok_or_else(|| "volume produced no mount".to_string())
        },
    )
    .await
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
    let mut spec = OciBundleSpec::new(launch.command.clone(), env);
    if !launch.volumes.is_empty() {
        let mounts = validate_volumes_bounded(launch.volumes.clone()).await?;
        spec.mounts.extend(mounts);
    }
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
    let pulled: Option<(String, Vec<PathBuf>)> = if launch.auto_pull {
        let reference = registry::OciReference::parse(&launch.image)?;
        let client = registry::RegistryClient::new();
        // Opportunistic pre-pull eviction (fail-open: sensing
        // trouble never blocks the download). Snapshots go first:
        // baselines rebuild locally while blobs re-download.
        if let Some(policy) = launch.gc_policy {
            let now = std::time::SystemTime::now();
            gc::evict_snapshots_if_pressured(&snapshots, policy, now);
            gc::evict_if_pressured(&cache, &store, policy, now);
        }
        let resolved = pull::ensure_image(&client, &cache, &store, &reference).await?;
        let layers = resolved
            .layers
            .iter()
            .map(|layer| cache.path_for(&layer.digest))
            .collect::<Result<_, _>>()?;
        Some((resolved.manifest_digest, layers))
    } else {
        None
    };
    let dir = assemble_bundle_at(bundle_parent, &id, &spec)?;
    let mut guard = OciBundleGuard::new(runtime.clone(), id.clone(), dir.clone());
    if let Some((digest, layers)) = &pulled {
        // Snapshot baselines provision the rootfs in ~0ms; misses
        // unpack once and publish for the next launch.
        if let Err(e) = snapshot::provision_rootfs(
            &snapshots,
            digest,
            |target| unpack::unpack_layers(layers, target),
            &dir.join("rootfs"),
        ) {
            guard.teardown().await;
            return Err(e);
        }
    }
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
    let child = match cmd.spawn() {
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
    let _egress_guard = crate::egress::EgressGuard::acquire(launch.network_egress_filtering)?;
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
    let _egress_guard = crate::egress::EgressGuard::acquire(launch.network_egress_filtering)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Fake runnable binary (executable bit where the platform has one).
    fn fake_runtime(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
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
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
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
            ("/mnt/dead/../../tmp/keyN", &["/mnt/dead", "/tmp/keyn"][..]),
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
            let plan = AdmissionPlan::for_anchored(std::path::Path::new(source), &[]);
            assert_eq!(plan.domains, domains, "{source}");
        }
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
        assert_eq!(trie.check(&prefix, &parts, true), None);
        trie.insert(&dead);
        assert_eq!(trie.check(&prefix, &parts, true), None);
        trie.insert(&dead);
        assert_eq!(
            trie.check(&prefix, &parts, true),
            Some("/mnt/dead".to_string())
        );
        // Sibling shares the `/mnt` node (stalled 0) but never the blame.
        let (sibling, sparts) = split_key_parts(Path::new("/mnt/cache/x"));
        assert_eq!(trie.check(&sibling, &sparts, true), None);
        // A traversal crossing the stall trips on the same prefix.
        let (crossed, cparts) = split_key_parts(Path::new("/tmp/../mnt/dead/y"));
        assert_eq!(
            trie.check(&crossed, &cparts, true),
            Some("/mnt/dead".to_string())
        );
        // Drain to under-cap, then to pruned-clean.
        trie.remove(&dead);
        assert_eq!(trie.check(&prefix, &parts, true), None);
        trie.remove(&dead);
        assert!(trie.roots.is_empty());
        // Bare-`/` hangs block everything under the root.
        let floor = StalledPath::of(Path::new("/"));
        trie.insert(&floor);
        trie.insert(&floor);
        assert_eq!(trie.check(&prefix, &parts, true), Some("/".to_string()));
        trie.remove(&floor);
        trie.remove(&floor);
        assert!(trie.roots.is_empty());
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

    /// Sibling mount isolation: 2 timeouts on `/mnt/dead/x` (plus
    /// stalled-fast retries) leave `/mnt/cache/x` admitted and
    /// passing immediately throughout — exact-path blame, never a
    /// shared-parent quarantine.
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
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
    }

    /// Symlink-following attribution: `/tmp/portal -> /mnt/dead`
    /// stalling inside `/mnt/dead` blames `/mnt/dead` plus the
    /// portal link itself (retries of both refuse stalled-fast)
    /// while `/tmp/healthy` and `/mnt/cache` pass immediately
    /// throughout. The traced walk reports the real steps; only
    /// the hang inside the dead target is simulated.
    #[tokio::test]
    async fn keyed_validation_attributes_symlink_hang() {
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
                    // Real traced walk: prefixes plus the portal
                    // link land in the breadcrumb...
                    validate_user_volume_source_traced(&source, |step| match step {
                        TracedStep::Prefix(prefix) => bc.report_prefix(&prefix),
                        TracedStep::Link(link) => bc.report_link(&link),
                    })
                    .unwrap();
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
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
        // The portal spelling and the dead target both refuse
        // stalled-fast; healthy neighbors pass immediately.
        for stalled in [
            AdmissionPlan::for_anchored(&source, &[]),
            AdmissionPlan::for_anchored(Path::new("/mnt/dead/y"), &[]),
        ] {
            let err = run_keyed_validation_bounded(
                &tracker,
                &stalled,
                &sem,
                std::time::Duration::from_secs(5),
                |_bc| Ok::<u32, String>(42),
            )
            .await
            .unwrap_err();
            assert!(err.contains("stalled"), "{err}");
        }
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
        let plan = AdmissionPlan::for_anchored(Path::new("/tmp/../mnt/dead/x"), &[]);
        for _ in 0..2 {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
            let handle = tokio::spawn({
                let (tracker, sem, plan) = (tracker.clone(), sem.clone(), plan.clone());
                async move {
                    run_keyed_validation_bounded(
                        &tracker,
                        &plan,
                        &sem,
                        std::time::Duration::from_secs(30),
                        |bc| {
                            bc.report_prefix(std::path::Path::new("/mnt/dead"));
                            let _ = started_tx.send(());
                            std::thread::sleep(std::time::Duration::from_secs(5));
                            Ok::<(), String>(())
                        },
                    )
                    .await
                }
            });
            // Abort only once the worker is inside (spawned and
            // reporting), so the cancel guard settles a live call.
            started_rx.await.unwrap();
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
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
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
            AdmissionPlan::for_anchored(Path::new("/tmp/key0/../../mnt/dead/data"), &[]),
            AdmissionPlan::for_anchored(Path::new("/tmp/key1/../../mnt/dead/data"), &[]),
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
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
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
        let plan = AdmissionPlan::for_anchored(Path::new("/mnt/dead/../../tmp/key0"), &[]);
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
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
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
        let plan = AdmissionPlan::for_anchored(Path::new("/tmp/../mnt/dead/../../opt/data"), &[]);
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
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT - 2);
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
            tracker.admit(&plan, far).await.unwrap(),
            tracker.admit(&plan, far).await.unwrap(),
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
            tracker.admit(&plan, far).await.unwrap(),
            tracker.admit(&plan, far).await.unwrap(),
        ];
        let start = std::time::Instant::now();
        let err = tracker
            .admit(
                &plan,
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
        let plan = AdmissionPlan::for_source(std::path::Path::new("/opt/data"));
        let far = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let _held = [
            tracker.admit(&plan, far).await.unwrap(),
            tracker.admit(&plan, far).await.unwrap(),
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
        assert_eq!(sem.available_permits(), MAX_TOTAL_INFLIGHT);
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
        // A sibling path under the same parent is NOT capped by it:
        // `/mnt/dead/b` hangs on its own rails (exact paths, never
        // a shared-parent quarantine).
        let err = validate_volumes_with(&tracker, &sem, budget, vec![vol("/mnt/dead/b")], slow)
            .await
            .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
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
}

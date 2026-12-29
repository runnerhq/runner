//! Multi-tier sandbox engine: instant switching between lightweight
//! process isolation (community), hardware-isolated microVMs
//! (enterprise), and OCI containers behind one [`SandboxEngine`] interface.
//!
//! * [`SandboxDriver::Process`] — unprivileged user + mount namespaces with
//!   an ephemeral tmpfs workspace (falls back to a plain governed spawn
//!   where user namespaces are unavailable).
//! * [`SandboxDriver::MicroVm`] — Firecracker microVM with vsock guest
//!   dispatch: the engine boots the guest, runs the command via the
//!   in-guest agent, streams its stdio, and tears the VM down. It fails
//!   closed (clean errors, never silent host execution) without KVM,
//!   the Firecracker binary, or kernel/rootfs images.
//! * [`SandboxDriver::Container`] — OCI container via a probed host
//!   runtime (`crun`, `runc`, `youki`, `podman`, `docker`), executing
//!   against a generated v1.0.2 bundle. Fails closed without a
//!   runtime. `execute_container` is implemented and live.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::process::Command as TokioCommand;

use crate::microvm::{probe_kvm, MicroVmConfig, MicroVmSupervisor};
#[cfg(not(target_os = "macos"))]
use crate::mounts::probe_userns;
use crate::mounts::{sanitize_job_id, Workspace};
use runner_core::governor::darwin::QosBackend;

/// Isolation tier selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxDriver {
    /// Community tier: process namespaces + tmpfs workspace.
    #[default]
    Process,
    /// Enterprise tier: Firecracker microVM.
    MicroVm,
    /// OCI container tier: probed host runtime + generated bundle.
    Container,
}

impl SandboxDriver {
    /// Parse a driver name (`process` / `microvm` / `container`,
    /// case-insensitive).
    pub fn from_name(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "process" => Ok(Self::Process),
            "microvm" | "micro-vm" | "firecracker" => Ok(Self::MicroVm),
            "container" | "oci" => Ok(Self::Container),
            other => Err(format!(
                "unknown sandbox driver: '{other}' (want process|microvm|container)"
            )),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::MicroVm => "microvm",
            Self::Container => "container",
        }
    }
}

/// Unified entrypoint for tier-selected isolated execution.
#[derive(Debug)]
pub struct SandboxEngine {
    driver: SandboxDriver,
    microvm: Option<MicroVmConfig>,
    firecracker_bin: PathBuf,
    microvm_snapshots: bool,
    microvm_snapshot_dir: Option<PathBuf>,
    tool_cache: Option<PathBuf>,
    strict: bool,
    network_egress_filtering: bool,
    network_profile: Option<crate::network::NetworkProfile>,
    secret_bindings: Vec<crate::secret_proxy::SecretBindingSpec>,
    container: crate::oci::ContainerLaunch,
    cgroup: Option<runner_core::governor::cgroup::CgroupSlice>,
}

impl SandboxEngine {
    pub fn new(driver: SandboxDriver) -> Self {
        Self {
            driver,
            microvm: None,
            firecracker_bin: PathBuf::from("firecracker"),
            microvm_snapshots: true,
            microvm_snapshot_dir: None,
            tool_cache: None,
            strict: false,
            network_egress_filtering: false,
            network_profile: None,
            secret_bindings: Vec::new(),
            container: crate::oci::ContainerLaunch::default(),
            cgroup: None,
        }
    }

    /// Attach the microVM configuration used by the [`SandboxDriver::MicroVm`] tier.
    pub fn with_microvm(mut self, config: MicroVmConfig, firecracker_bin: PathBuf) -> Self {
        self.microvm = Some(config);
        self.firecracker_bin = firecracker_bin;
        self
    }

    /// Inject `RUNNER_TOOL_CACHE` into process and container children.
    pub fn with_tool_cache(mut self, dir: Option<PathBuf>) -> Self {
        self.tool_cache = dir;
        self
    }

    /// Enable the content-addressed Firecracker snapshot cache.
    /// `dir` `None` uses the default cache directory. A failed
    /// capture or load falls back to a cold boot.
    pub fn with_microvm_snapshots(mut self, enabled: bool, dir: Option<PathBuf>) -> Self {
        self.microvm_snapshots = enabled;
        self.microvm_snapshot_dir = dir;
        self
    }

    /// Attach the launch template used by the [`SandboxDriver::Container`]
    /// tier (CLI flags resolved over config; command/timeout fill in
    /// per call).
    pub fn with_container_launch(mut self, launch: crate::oci::ContainerLaunch) -> Self {
        self.container = launch;
        self
    }

    /// Fail closed instead of running unsandboxed when Tier-2 is
    /// unavailable (see [`is_strict`](runner_core::config::is_strict)).
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Enforce the outbound network boundary across the job (Process
    /// tier only; the MicroVM tier's guest traffic never traverses the
    /// host socket path these filters govern, and the Container tier
    /// reads the flag from its launch template). Guard failures abort
    /// the job instead of running unfiltered.
    pub fn with_network_egress_filtering(mut self, enabled: bool) -> Self {
        self.network_egress_filtering = enabled;
        self
    }

    /// Attach an optional per-sandbox egress profile. `None` keeps the
    /// existing [`Self::with_network_egress_filtering`] path.
    pub fn with_network_profile(mut self, profile: Option<crate::network::NetworkProfile>) -> Self {
        self.network_profile = profile;
        self
    }

    /// Attach optional secret bindings for the loopback placeholder proxy.
    pub fn with_secret_bindings(
        mut self,
        bindings: Vec<crate::secret_proxy::SecretBindingSpec>,
    ) -> Self {
        self.secret_bindings = bindings;
        self
    }

    /// Pin the cgroup slice process-tier children join (`None`
    /// resolves the system default at spawn; tests inject a fake
    /// root instead of mutating process-global env).
    pub fn with_cgroup_slice(mut self, slice: runner_core::governor::cgroup::CgroupSlice) -> Self {
        self.cgroup = Some(slice);
        self
    }

    pub fn driver(&self) -> SandboxDriver {
        self.driver
    }

    /// Execute a command under the selected tier, returning its exit code.
    ///
    /// Process tier: tmpfs user-namespace sandbox (or governed direct
    /// spawn where namespaces are unavailable), stdio inherited, timeout
    /// kills the child. MicroVM tier: boots the guest, dispatches the
    /// command over vsock to the in-guest agent, streams its stdio, and
    /// tears the VM down. Container tier: probes the OCI runtime,
    /// assembles an ephemeral bundle, streams stdio with timeout
    /// escalation, and tears everything down.
    pub async fn execute(&self, command: &[String], timeout: Duration) -> Result<i32, String> {
        match self.driver {
            SandboxDriver::Process => {
                // The process path records the guard it actually holds.
                // This line never claims live egress on its own.
                crate::egress::log_isolation_attestation(
                    "process",
                    process_engine_confinement(),
                    self.strict,
                    false,
                );
                execute_process(
                    command,
                    timeout,
                    Arc::new(runner_core::governor::darwin::DarwinQos),
                    self.strict,
                    self.network_egress_filtering,
                    self.network_profile.clone(),
                    self.secret_bindings.clone(),
                    self.cgroup.as_ref(),
                    self.tool_cache.as_deref(),
                )
                .await
            }
            SandboxDriver::MicroVm => {
                if !self.secret_bindings.is_empty() {
                    return Err(
                        "host-loopback placeholder proxying is not yet supported in isolated network namespaces"
                            .to_string(),
                    );
                }
                // Guest traffic does not traverse the host egress guard.
                crate::egress::log_isolation_attestation(
                    "microvm",
                    crate::egress::Confinement::Unconfined,
                    self.strict,
                    false,
                );
                self.execute_microvm(command, timeout).await
            }
            SandboxDriver::Container => {
                if !self.secret_bindings.is_empty() {
                    return Err(
                        "host-loopback placeholder proxying is not yet supported in isolated network namespaces"
                            .to_string(),
                    );
                }
                // The launch template is authoritative (egress flag
                // included); only command/timeout fill in per call.
                let mut launch = self.container.clone();
                launch.command = command.to_vec();
                launch.timeout = timeout;
                if launch.network_profile.is_none() {
                    launch.network_profile = self.network_profile.clone();
                }
                if let Some(dir) = &self.tool_cache {
                    let pair = crate::worker::tool_cache_pair(dir);
                    let entry = format!("{}={}", pair.0, pair.1);
                    match launch.env.as_mut() {
                        Some(env) => env.push(entry),
                        None => launch.env = Some(vec![entry]),
                    }
                }
                crate::egress::log_isolation_attestation(
                    "container",
                    crate::egress::Confinement::Unconfined,
                    self.strict,
                    false,
                );
                crate::oci::execute_container(launch).await
            }
        }
    }

    async fn execute_microvm(&self, command: &[String], timeout: Duration) -> Result<i32, String> {
        if command.is_empty() {
            return Err("no command to execute".to_string());
        }
        if !probe_kvm() {
            return Err("/dev/kvm unavailable: Tier-1 microVMs need KVM".to_string());
        }
        let config = self.microvm.clone().ok_or_else(|| {
            "microvm tier needs kernel/rootfs images (see sandbox config)".to_string()
        })?;
        if self.microvm_snapshots {
            match self.run_from_snapshot(&config, command, timeout).await {
                Ok(code) => return Ok(code),
                Err(err) => {
                    eprintln!("runner: microvm snapshot path failed ({err}); cold boot");
                }
            }
        }
        let mut supervisor = MicroVmSupervisor::new(config.clone());
        supervisor.launch(&self.firecracker_bin).await?;
        let code = dispatch_command(&config.vsock_path, command, timeout, true).await;
        supervisor.shutdown().await;
        code
    }

    async fn run_from_snapshot(
        &self,
        config: &MicroVmConfig,
        command: &[String],
        timeout: Duration,
    ) -> Result<i32, String> {
        use crate::microvm::{capture_golden_snapshot, open_restored_vm, MicrovmSnapshotCache};
        let root = self
            .microvm_snapshot_dir
            .clone()
            .unwrap_or_else(MicrovmSnapshotCache::default_dir);
        let cache = MicrovmSnapshotCache::new(root);
        let key = MicrovmSnapshotCache::key_for(&config.kernel_path, &config.rootfs_path)?;
        if !cache.is_complete(&key) {
            capture_golden_snapshot(
                &cache,
                &key,
                &config.kernel_path,
                &config.rootfs_path,
                &self.firecracker_bin,
            )
            .await?;
            if !cache.is_complete(&key) {
                return Err("microvm snapshot was not published".to_string());
            }
        }
        let (mut supervisor, vsock) =
            open_restored_vm(&cache, &key, &config.kernel_path, &self.firecracker_bin).await?;
        let code = dispatch_command(&vsock, command, timeout, true).await;
        supervisor.shutdown().await;
        code
    }
}

async fn dispatch_command(
    vsock: &std::path::Path,
    command: &[String],
    timeout: Duration,
    inherit_env: bool,
) -> Result<i32, String> {
    let (entropy_seed_b64, instance_hostname) = fresh_vm_identity();
    let request = runner_guest_agent::ExecRequest {
        pty: None,
        stdin_b64: None,
        argv: command.to_vec(),
        cwd: "/".to_string(),
        env: if inherit_env {
            std::env::vars().collect()
        } else {
            Vec::new()
        },
        timeout_secs: timeout.as_secs().max(1),
        entropy_seed_b64,
        instance_hostname,
        keep_alive: None,
        services: Vec::new(),
        stream_stdin: None,
        secret_proxy: None,
    };
    crate::vsock::dispatch(
        vsock,
        &request,
        timeout,
        &mut tokio::io::stdout(),
        &mut tokio::io::stderr(),
    )
    .await
}

fn fresh_vm_identity() -> (Option<String>, Option<String>) {
    use rand::RngCore;
    let mut seed = [0u8; 64];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, seed);
    let hex: String = seed
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    (Some(encoded), Some(format!("runner-vm-{hex}")))
}

fn process_engine_confinement() -> crate::egress::Confinement {
    #[cfg(windows)]
    {
        if crate::winbox::probe_ready() {
            crate::egress::Confinement::AppContainer
        } else {
            crate::egress::Confinement::Unconfined
        }
    }
    #[cfg(target_os = "macos")]
    {
        crate::egress::Confinement::Seatbelt
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if probe_userns() {
            crate::egress::Confinement::UserNs
        } else {
            crate::egress::Confinement::Unconfined
        }
    }
}

fn next_engine_job_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "engine-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// Spawn errors worth one retry: the observed `pre_exec` unshare-race
/// ENOENT (flakes spawning on-PATH binaries under test concurrency)
/// plus the classic transient spawn errnos. Genuine failures surface
/// unchanged after the single backoff. Deliberately broader than
/// worker.rs's busy-only policy, which stays pinned by its own test.
fn is_transient_spawn_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        NotFound | ExecutableFileBusy | ResourceBusy | OutOfMemory | WouldBlock
    )
}

/// Spawn with one retry on transient errors (10ms backoff); every other
/// error — and the second transient failure — returns immediately.
async fn spawn_with_transient_retry(
    cmd: &mut TokioCommand,
) -> std::io::Result<tokio::process::Child> {
    match cmd.spawn() {
        Ok(child) => Ok(child),
        Err(e) if is_transient_spawn_error(&e) => {
            tokio::time::sleep(Duration::from_millis(10)).await;
            cmd.spawn()
        }
        Err(e) => Err(e),
    }
}

#[cfg_attr(not(unix), allow(unused_variables))]
#[allow(clippy::too_many_arguments)]
async fn execute_process(
    command: &[String],
    timeout: Duration,
    qos: Arc<dyn QosBackend>,
    strict: bool,
    network_egress_filtering: bool,
    network_profile: Option<crate::network::NetworkProfile>,
    secret_bindings: Vec<crate::secret_proxy::SecretBindingSpec>,
    cgroup: Option<&runner_core::governor::cgroup::CgroupSlice>,
    tool_cache: Option<&Path>,
) -> Result<i32, String> {
    if command.is_empty() {
        return Err("no command to execute".to_string());
    }
    // Windows Tier-2 installs package-SID filters inside the confined
    // spawn. An unscoped session here would cover the whole host and
    // hide that scoping.
    #[cfg(windows)]
    if crate::winbox::probe_ready() {
        return execute_process_confined(
            command,
            timeout,
            strict,
            network_egress_filtering,
            network_profile,
            secret_bindings,
            tool_cache,
        )
        .await;
    }
    // Egress boundary: acquire before any setup and hold across the
    // job; any failure aborts instead of running unfiltered.
    let egress_guard = if network_profile.is_some() {
        crate::egress::EgressGuard::acquire_for_launch(
            network_egress_filtering,
            network_profile.as_ref(),
            None,
            strict,
            false,
        )
        .await?
    } else {
        crate::egress::EgressGuard::acquire(network_egress_filtering)?
    };
    let egress_live = egress_guard.as_ref().is_some_and(|guard| guard.is_live());
    let _egress_guard = egress_guard;
    #[cfg(windows)]
    if strict {
        return Err(
            "sandbox unavailable on Windows: --strict refuses unsandboxed execution".to_string(),
        );
    }
    #[cfg(windows)]
    eprintln!("governor disabled: Windows Tier-3 mode");
    let workspace = Workspace::create(&sanitize_job_id(&next_engine_job_id()))
        .map_err(|e| format!("workspace setup failed: {e}"))?;
    // macOS Tier-2 is Seatbelt, applied in `sandbox_pre_exec`; the
    // userns probe is Linux-only.
    #[cfg(target_os = "macos")]
    let sandboxed = true;
    #[cfg(not(target_os = "macos"))]
    let sandboxed = probe_userns();
    if strict && !sandboxed {
        return Err("sandbox unavailable: --strict refuses unsandboxed execution".to_string());
    }
    crate::egress::log_isolation_attestation(
        "process",
        crate::egress::host_confinement(sandboxed),
        strict,
        egress_live,
    );

    let mut cmd = TokioCommand::new(&command[0]);
    cmd.args(&command[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    if let Some(dir) = tool_cache {
        let (key, value) = crate::worker::tool_cache_pair(dir);
        cmd.env(key, value);
    }
    let proxy = start_process_secret_proxy(network_profile.as_ref(), &secret_bindings).await?;
    if let Some(proxy) = proxy.as_ref() {
        apply_secret_proxy_env(&mut cmd, proxy, &secret_bindings);
    }
    // QoS hook always installed (no-op off macOS); the sandbox setup
    // rides along when Tier-2 is available (userns on Linux, Seatbelt
    // on macOS). The job cwd is the workspace either way (child-side
    // chdir when sandboxed, parent-side otherwise).
    let mut spec = if sandboxed {
        Some(workspace.sandbox_spec()?)
    } else {
        cmd.current_dir(workspace.path());
        None
    };
    // Carry the egress flag into the child spec (Seatbelt network
    // verbs on macOS; inert elsewhere).
    if let Some(spec) = spec.as_mut() {
        spec.network_egress_filtering = network_egress_filtering;
    }
    runner_core::governor::darwin::install_child_hook(
        &mut cmd,
        qos,
        spec.map(|spec| move || crate::mounts::sandbox_pre_exec(&spec, strict)),
    );

    let mut child = match spawn_with_transient_retry(&mut cmd).await {
        Ok(child) => child,
        Err(e) => {
            shutdown_secret_proxy(proxy).await;
            return Err(format!("failed to spawn command: {e}"));
        }
    };
    // Best-effort fork-bomb containment (same value as the worker
    // tier; idempotent, loud when undelegated, never fatal) plus
    // slice attachment, so process-tier children outside
    // runner.slice actually enter it.
    #[cfg(unix)]
    {
        let system;
        let slice = match cgroup {
            Some(slice) => slice,
            None => {
                system = runner_core::governor::cgroup::CgroupSlice::system_default();
                &system
            }
        };
        crate::worker::constrain_slice_forks(slice);
        if let Some(pid) = child.id() {
            crate::worker::attach_to_slice(slice, pid);
        }
    }
    #[cfg(windows)]
    let _per_job_cap = child.id().and_then(crate::worker::constrain_child_forks);
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => {
            shutdown_secret_proxy(proxy).await;
            return Err(format!("command wait failed: {e}"));
        }
        Err(_) => {
            child.kill().await.ok();
            shutdown_secret_proxy(proxy).await;
            return Err(format!("command timed out after {}s", timeout.as_secs()));
        }
    };
    shutdown_secret_proxy(proxy).await;
    Ok(status.code().unwrap_or(1))
}

async fn start_process_secret_proxy(
    profile: Option<&crate::network::NetworkProfile>,
    bindings: &[crate::secret_proxy::SecretBindingSpec],
) -> Result<Option<crate::secret_proxy::SecretProxyHandle>, String> {
    if bindings.is_empty() {
        return Ok(None);
    }
    let config =
        crate::secret_proxy::SecretProxyConfig::from_network_profile(profile, bindings.to_vec())?;
    Ok(Some(
        crate::secret_proxy::SecretProxyHandle::start(config).await?,
    ))
}

fn apply_secret_proxy_env(
    cmd: &mut TokioCommand,
    proxy: &crate::secret_proxy::SecretProxyHandle,
    bindings: &[crate::secret_proxy::SecretBindingSpec],
) {
    for binding in bindings {
        cmd.env_remove(&binding.env_name);
    }
    cmd.env_remove("NO_PROXY");
    cmd.env_remove("no_proxy");
    for (key, value) in proxy.sandbox_env() {
        cmd.env(key, value);
    }
}

async fn shutdown_secret_proxy(proxy: Option<crate::secret_proxy::SecretProxyHandle>) {
    if let Some(proxy) = proxy {
        proxy.shutdown().await;
    }
}

#[cfg(windows)]
async fn execute_process_confined(
    command: &[String],
    timeout: Duration,
    strict: bool,
    network_egress_filtering: bool,
    network_profile: Option<crate::network::NetworkProfile>,
    secret_bindings: Vec<crate::secret_proxy::SecretBindingSpec>,
    tool_cache: Option<&Path>,
) -> Result<i32, String> {
    let workspace = Workspace::create(&sanitize_job_id(&next_engine_job_id()))
        .map_err(|e| format!("workspace setup failed: {e}"))?;
    let tag = workspace
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("job");
    let writable_dirs = tool_cache
        .map(|dir| vec![dir.to_path_buf()])
        .unwrap_or_default();
    let plan = crate::winbox::WindowsSandboxPlan::new(
        tag,
        workspace.path().to_path_buf(),
        workspace.path().to_path_buf(),
        Vec::new(),
        writable_dirs,
        crate::winbox::WindowsCapabilityFlags {
            internet_client: true,
        },
    )?;
    let mut env = tool_cache
        .map(crate::worker::tool_cache_pair)
        .into_iter()
        .collect::<Vec<_>>();
    let proxy = start_process_secret_proxy(network_profile.as_ref(), &secret_bindings).await?;
    if let Some(proxy) = proxy.as_ref() {
        env.retain(|(key, _)| {
            !key.eq_ignore_ascii_case("NO_PROXY")
                && !secret_bindings
                    .iter()
                    .any(|binding| binding.env_name.eq_ignore_ascii_case(key))
        });
        env.extend(proxy.sandbox_env());
    }
    let _profile_guard = if network_profile.is_some() {
        crate::egress::EgressGuard::acquire_for_launch(
            network_egress_filtering,
            network_profile.as_ref(),
            None,
            strict,
            false,
        )
        .await?
    } else {
        None
    };
    let confined = match crate::winbox::spawn_confined(
        command,
        &plan,
        &env,
        None,
        crate::worker::spawn_confined_egress_flag(
            network_egress_filtering,
            _profile_guard.is_some(),
        ),
        strict,
    ) {
        Ok(confined) => confined,
        Err(err) => {
            shutdown_secret_proxy(proxy).await;
            return Err(format!("failed to spawn command: {err}"));
        }
    };
    let confinement = match confined.mode {
        crate::winbox::WindowsIsolationMode::AppContainer => {
            crate::egress::Confinement::AppContainer
        }
        crate::winbox::WindowsIsolationMode::RestrictedToken => {
            crate::egress::Confinement::RestrictedToken
        }
    };
    let egress_live =
        _profile_guard.as_ref().is_some_and(|guard| guard.is_live()) || confined.egress_live();
    crate::egress::log_isolation_attestation("process", confinement, strict, egress_live);
    let _cap = crate::worker::constrain_child_forks(confined.id());
    if let Err(err) = runner_core::governor::windows::assign_to_system_job(confined.id()) {
        eprintln!("runner: windows job assign failed ({err})");
    }
    let started = std::time::Instant::now();
    loop {
        match confined
            .try_wait()
            .map_err(|err| format!("command wait failed: {err}"))?
        {
            Some(code) => {
                shutdown_secret_proxy(proxy).await;
                return Ok(code);
            }
            None if started.elapsed() >= timeout => {
                confined.kill();
                shutdown_secret_proxy(proxy).await;
                return Err(format!("command timed out after {}s", timeout.as_secs()));
            }
            None => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_names_parse_and_round_trip() {
        assert_eq!(
            SandboxDriver::from_name("process").unwrap(),
            SandboxDriver::Process
        );
        assert_eq!(
            SandboxDriver::from_name("MicroVM").unwrap(),
            SandboxDriver::MicroVm
        );
        assert_eq!(
            SandboxDriver::from_name("firecracker").unwrap(),
            SandboxDriver::MicroVm
        );
        assert_eq!(
            SandboxDriver::from_name("container").unwrap(),
            SandboxDriver::Container
        );
        assert_eq!(
            SandboxDriver::from_name("OCI").unwrap(),
            SandboxDriver::Container
        );
        assert!(SandboxDriver::from_name("gvisor").is_err());
        assert_eq!(SandboxDriver::default(), SandboxDriver::Process);
        assert_eq!(SandboxDriver::MicroVm.name(), "microvm");
        assert_eq!(SandboxDriver::Container.name(), "container");
    }

    /// Missing runtime fails closed before any spawn (bogus
    /// override: the probe rejects it naming the path).
    #[tokio::test]
    async fn container_tier_missing_runtime_fails_closed() {
        let launch = crate::oci::ContainerLaunch {
            runtime_override: Some(PathBuf::from("/nonexistent/oci-runtime")),
            image: "test:latest".to_string(),
            ..crate::oci::ContainerLaunch::default()
        };
        let engine = SandboxEngine::new(SandboxDriver::Container).with_container_launch(launch);
        let err = engine
            .execute(&["true".to_string()], Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(err.contains("not a runnable binary"), "{err}");
    }

    /// Exit-0 / exit-nonzero argv per platform (`true`/`false` don't
    /// exist on Windows; `cmd /c exit N` propagates N).
    fn exit_zero_argv() -> Vec<String> {
        if cfg!(windows) {
            vec!["cmd".to_string(), "/c".to_string(), "exit 0".to_string()]
        } else {
            vec!["true".to_string()]
        }
    }

    fn exit_nonzero_argv() -> Vec<String> {
        if cfg!(windows) {
            vec!["cmd".to_string(), "/c".to_string(), "exit 3".to_string()]
        } else {
            vec!["false".to_string()]
        }
    }

    #[tokio::test]
    async fn process_tier_runs_and_propagates_exit_codes() {
        let engine = SandboxEngine::new(SandboxDriver::Process);
        let ok = engine
            .execute(&exit_zero_argv(), Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(ok, 0);
        let fail = engine
            .execute(&exit_nonzero_argv(), Duration::from_secs(30))
            .await
            .unwrap();
        assert_ne!(fail, 0);
        assert!(engine.execute(&[], Duration::from_secs(5)).await.is_err());
    }

    /// Process-tier spawns apply the fork-bomb ceiling and join
    /// the injected slice (no env mutation: parallel tests can
    /// never observe or disturb this fixture).
    #[cfg(unix)]
    #[tokio::test]
    async fn process_tier_constrains_system_slice_pids() {
        let dir = runner_core::test_support::TempDir::new("driver-pids").unwrap();
        let slice_dir = dir.path().join("runner.slice");
        std::fs::create_dir_all(&slice_dir).unwrap();
        let slice = runner_core::governor::cgroup::CgroupSlice::new(slice_dir);
        let engine = SandboxEngine::new(SandboxDriver::Process).with_cgroup_slice(slice);
        engine
            .execute(&exit_zero_argv(), Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("runner.slice").join("pids.max")).unwrap(),
            "512"
        );
        // The child entered the slice: cgroup.procs carries a pid.
        let procs =
            std::fs::read_to_string(dir.path().join("runner.slice").join("cgroup.procs")).unwrap();
        assert!(procs.trim().parse::<u32>().is_ok(), "{procs:?}");
    }

    #[test]
    fn transient_spawn_errors_cover_flake_kinds() {
        use std::io::{Error, ErrorKind::*};
        // Retried: observed pre_exec-race ENOENT plus the classic
        // transient spawn errnos.
        for kind in [
            NotFound,
            ExecutableFileBusy,
            ResourceBusy,
            OutOfMemory,
            WouldBlock,
        ] {
            assert!(
                is_transient_spawn_error(&Error::new(kind, "x")),
                "{kind:?} should retry"
            );
        }
        // Never retried: genuine failures stay loud and fast.
        for kind in [
            PermissionDenied,
            InvalidInput,
            TimedOut,
            BrokenPipe,
            AlreadyExists,
            InvalidData,
            UnexpectedEof,
            AddrInUse,
            ConnectionRefused,
        ] {
            assert!(
                !is_transient_spawn_error(&Error::new(kind, "x")),
                "{kind:?} should not retry"
            );
        }
    }

    #[tokio::test]
    async fn transient_retry_surfaces_persistent_errors_fast() {
        // A genuinely missing binary still errors (after one bounded
        // retry), with no long backoff loop.
        let engine = SandboxEngine::new(SandboxDriver::Process);
        let start = std::time::Instant::now();
        let err = engine
            .execute(&["/no/such/binary-xyz".to_string()], Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(err.contains("failed to spawn"), "{err}");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "retry took too long: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn process_tier_propagates_tool_cache_env() {
        let dir = runner_core::test_support::TempDir::new("engine-toolcache").unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir(&cache).unwrap();
        let marker = cache.to_string_lossy().into_owned();
        let engine = SandboxEngine::new(SandboxDriver::Process).with_tool_cache(Some(cache));
        let command = if cfg!(windows) {
            let expected = marker.replace(' ', "_");
            vec![
                "cmd".to_string(),
                "/c".to_string(),
                format!("if [%RUNNER_TOOL_CACHE: =_%]==[{expected}] (exit 0) else (exit 4)"),
            ]
        } else {
            vec![
                "sh".to_string(),
                "-c".to_string(),
                format!("test \"$RUNNER_TOOL_CACHE\" = '{marker}'"),
            ]
        };
        let code = engine
            .execute(&command, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn process_spawns_apply_qos_best_effort() {
        use runner_core::governor::darwin::MockQos;
        let dir = runner_core::test_support::TempDir::new("driver-qos").unwrap();
        let log = dir.path().join("qos.log");
        let mock = Arc::new(MockQos::with_log(log.clone()));
        let code = execute_process(
            &exit_zero_argv(),
            Duration::from_secs(30),
            mock,
            false,
            false,
            None,
            Vec::new(),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        // The QoS log is written by the pre_exec child hook, which has
        // no Windows counterpart (no fork); spawns proceed unhooked.
        if cfg!(unix) {
            assert_eq!(std::fs::read_to_string(&log).unwrap(), "process\n");
        }
        // A failing backend never fails the spawn.
        let failing = Arc::new(MockQos::new());
        failing.set_failing();
        let code = execute_process(
            &exit_zero_argv(),
            Duration::from_secs(30),
            failing,
            false,
            false,
            None,
            Vec::new(),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn microvm_tier_fails_closed_without_kvm_or_config() {
        // No config at all: KVM probe fires first on hosts without /dev/kvm,
        // config error fires on KVM hosts. Either way: clean Err, no panic,
        // and definitely no host execution.
        let engine = SandboxEngine::new(SandboxDriver::MicroVm);
        let err = engine
            .execute(&["id".to_string()], Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(
            err.contains("KVM") || err.contains("kernel/rootfs"),
            "unexpected error: {err}"
        );
    }
}

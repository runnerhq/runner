//! Unified machine lifecycle and fork orchestration (Candidate U
//! Phase 1).
//!
//! [`MachineRuntime`] drives [`MachineStore`] slots across backends:
//! MicroVM (live UDS snapshot fork), Container (CoW rootfs/workspace
//! bundle fork), and portable Process (CoW workspace fork). Fork
//! staging dirs are rolled back on any failure; only
//! [`MachineStore::commit_fork`] publishes a slot.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use runner_core::config::SandboxMachinesConfig;
use runner_core::fs::cow::cow_clone_tree;
use runner_core::fs::machine::{
    check_control_transition, resolve_machine_dir, validate_machine_exec, MachineBackend,
    MachineControlAction, MachineRecord, MachineState, MachineStore, NewMachineSpec, RootMode,
    MACHINE_BUNDLE_SUBDIR, MACHINE_WORKSPACE_SUBDIR,
};
use runner_core::governor::topology::{detect_extended_topology, CoreClass, ExtendedCpuTopology};
use runner_core::governor::vram::{plan_gpu_slice_fit, SliceCandidate, DEFAULT_SLICE_HEADROOM_MIB};
use runner_guest_agent::PtySpec;

use crate::microvm::{FirecrackerClient, MicroVmConfig, MicroVmSupervisor, RELATIVE_ROOTFS};
use crate::profiles::{resolve_profile, AgentHarnessPreset};

/// Run-state subdirectory inside a machine slot.
pub const MACHINE_RUN_SUBDIR: &str = "run";
/// Firecracker API socket name inside the run directory.
pub const MACHINE_API_SOCK: &str = "fc.sock";
/// Fork vsock UDS name inside the run directory.
pub const MACHINE_VSOCK_UDS: &str = "v.sock";

/// Fresh 64-byte CSPRNG seed, base64-encoded, for a forked guest.
fn fresh_entropy_seed_b64() -> String {
    use rand::RngCore;
    let mut seed = [0u8; 64];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, seed)
}

/// Parse a `--backend` value. `None` means `auto` (resolve from
/// config); anything else must name a backend fail-closed.
pub fn parse_backend(name: &str) -> Result<Option<MachineBackend>, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(None),
        "microvm" => Ok(Some(MachineBackend::Microvm)),
        "container" => Ok(Some(MachineBackend::Container)),
        "process" => Ok(Some(MachineBackend::Process)),
        other => Err(format!(
            "unsupported machine backend {other:?}: want auto|microvm|container|process"
        )),
    }
}

/// Resolve the effective backend: an explicit flag wins, `auto`
/// falls back to the configured default, and a bare `auto` chain
/// resolves to the portable process backend (microvm/container
/// are explicit opt-ins, never implicit).
pub fn resolve_backend(flag: &str, default_backend: &str) -> Result<MachineBackend, String> {
    match parse_backend(flag)? {
        Some(backend) => Ok(backend),
        None => Ok(parse_backend(default_backend)?.unwrap_or(MachineBackend::Process)),
    }
}

/// Parse a `--profile` value.
pub fn parse_profile(name: &str) -> Result<runner_core::fs::machine::WorkloadProfile, String> {
    use runner_core::fs::machine::WorkloadProfile;
    match name.trim().to_ascii_lowercase().as_str() {
        "agent-workspace" => Ok(WorkloadProfile::AgentWorkspace),
        "cuda-dev" => Ok(WorkloadProfile::CudaDev),
        "llm-inference" => Ok(WorkloadProfile::LlmInference),
        "media-pipeline" => Ok(WorkloadProfile::MediaPipeline),
        "nested-docker" => Ok(WorkloadProfile::NestedDocker),
        other => Err(format!(
            "unsupported machine profile {other:?}: want \
             agent-workspace|cuda-dev|llm-inference|media-pipeline|nested-docker"
        )),
    }
}

/// Parse a `--root` value.
pub fn parse_root_mode(name: &str) -> Result<runner_core::fs::machine::RootMode, String> {
    use runner_core::fs::machine::RootMode;
    match name.trim().to_ascii_lowercase().as_str() {
        "unprivileged" => Ok(RootMode::Unprivileged),
        "userns-root" => Ok(RootMode::UserNsRoot),
        "guest-root" => Ok(RootMode::GuestRoot),
        other => Err(format!(
            "unsupported machine root mode {other:?}: want unprivileged|userns-root|guest-root"
        )),
    }
}

/// Validated `machine create` options (flag strings in, typed spec
/// out). Shared by the CLI, MCP, and the control plane.
pub struct MachineCreateOptions<'a> {
    pub backend: &'a str,
    pub profile: &'a str,
    pub agent: Option<&'a str>,
    pub root: &'a str,
    pub gpu_count: u32,
    pub gpu_sku: Option<&'a str>,
    pub vcpus: u32,
    pub mem_mib: u64,
    pub services: bool,
}

/// Build a validated [`NewMachineSpec`]: parses every flag,
/// resolves the backend and agent preset env, and runs the spec
/// through [`resolve_profile`] so invalid combinations (a GPU
/// profile with zero devices, nested-docker on the process tier)
/// fail closed before any slot exists.
pub fn build_create_spec(
    name: &str,
    opts: &MachineCreateOptions<'_>,
    machines: &SandboxMachinesConfig,
) -> Result<NewMachineSpec, String> {
    use runner_core::fs::machine::{validate_machine_name, WorkloadProfile};

    validate_machine_name(name)?;
    let backend = resolve_backend(opts.backend, &machines.default_backend)?;
    let profile = parse_profile(opts.profile)?;
    let root_access = parse_root_mode(opts.root)?;
    if opts.vcpus == 0 {
        return Err("machine --vcpus must be >= 1".to_string());
    }
    if opts.mem_mib == 0 {
        return Err("machine --mem-mib must be >= 1".to_string());
    }
    let mut env = HashMap::new();
    if let Some(agent) = opts.agent {
        let preset = AgentHarnessPreset::parse(agent)?;
        env.insert(
            "RUNNER_AGENT_HARNESS".to_string(),
            preset.name().to_string(),
        );
        for (key, value) in preset.sandbox_env() {
            env.insert(key, value);
        }
    }
    let spec = NewMachineSpec {
        name: name.to_string(),
        backend,
        profile,
        root_access,
        services_enabled: opts.services || profile == WorkloadProfile::NestedDocker,
        docker_enabled: profile == WorkloadProfile::NestedDocker,
        gpu_sku: opts.gpu_sku.map(str::to_string),
        gpu_count: opts.gpu_count,
        vcpu_count: opts.vcpus,
        mem_size_mib: opts.mem_mib,
        env,
        tenant_id: None,
    };
    // Fail-closed profile validation (GPU floors, nested-docker
    // allowlist + tier pinning); the resolved spec is consumed by
    // launchers, the record keeps the requested shape.
    resolve_profile(
        spec.profile,
        spec.backend,
        machines,
        spec.gpu_count,
        spec.gpu_sku.as_deref(),
    )?;
    Ok(spec)
}

/// A booted fork: the live supervisor plus the identity to inject
/// on first exec (`entropy_seed_b64`, `instance_hostname`).
pub struct ForkBoot {
    pub supervisor: MicroVmSupervisor,
    pub entropy_seed_b64: String,
    pub instance_hostname: String,
}

/// Lifecycle and fork orchestration over a [`MachineStore`].
pub struct MachineRuntime {
    store: MachineStore,
    config: SandboxMachinesConfig,
}

impl MachineRuntime {
    /// Open the runtime from `[sandbox.machines]`. Refuses disabled
    /// stores and invalid configs fail-closed.
    pub fn open(config: &SandboxMachinesConfig) -> Result<Self, String> {
        if !config.enabled {
            return Err("sandbox.machines is disabled".to_string());
        }
        config.validate()?;
        let root = resolve_machine_dir(config.dir.as_deref());
        let store = MachineStore::open(root, config.max_machines, config.max_fork_depth)?;
        Ok(Self {
            store,
            config: config.clone(),
        })
    }

    pub fn store(&self) -> &MachineStore {
        &self.store
    }

    pub fn config(&self) -> &SandboxMachinesConfig {
        &self.config
    }

    /// Create a root machine slot.
    pub fn create_machine(&self, spec: &NewMachineSpec) -> Result<MachineRecord, String> {
        self.create_machine_with_quota(spec, None)
    }

    /// [`Self::create_machine`] with an optional tenant machine
    /// cap enforced atomically inside the store commit.
    pub fn create_machine_with_quota(
        &self,
        spec: &NewMachineSpec,
        tenant_max_machines: Option<usize>,
    ) -> Result<MachineRecord, String> {
        self.store
            .create_machine_with_quota(spec, tenant_max_machines)
    }

    fn slot_path(&self, name: &str) -> PathBuf {
        // Callers pass names already validated by a store load.
        self.store.root().join(name)
    }

    fn staging_dir(&self, fork_name: &str) -> PathBuf {
        self.store
            .root()
            .join(format!(".staging-{fork_name}-{}", std::process::id()))
    }

    /// Fork `parent` into `fork_name`: hydrate an independent
    /// workspace, fork backend artifacts into staging, and commit
    /// atomically. Staging is removed on any failure.
    pub async fn fork_machine(
        &self,
        parent: &str,
        fork_name: &str,
    ) -> Result<MachineRecord, String> {
        self.fork_machine_with_quota(parent, fork_name, None).await
    }

    /// [`Self::fork_machine`] with an optional tenant machine cap
    /// enforced atomically inside the store commit (the fork
    /// counts against the parent's tenant).
    pub async fn fork_machine_with_quota(
        &self,
        parent: &str,
        fork_name: &str,
        tenant_max_machines: Option<usize>,
    ) -> Result<MachineRecord, String> {
        // Preflight before touching the filesystem or the source VM:
        // a bad plan (notably a traversal fork_name) must fail with
        // zero staging dirs, zero hydration, and zero pause calls.
        let parent_record = self.store.validate_fork_plan(parent, fork_name)?;
        let staging = self.staging_dir(fork_name);
        if staging.exists() {
            // Our own pid-namespaced leftover from a killed fork; a
            // foreign dir cannot collide on this name.
            std::fs::remove_dir_all(&staging)
                .map_err(|e| format!("clear stale fork staging: {e}"))?;
        }
        std::fs::create_dir_all(&staging).map_err(|e| format!("create fork staging: {e}"))?;
        match self.fork_into_staging(&parent_record, &staging).await {
            Ok(()) => {
                let committed = self.store.commit_fork_with_quota(
                    &staging,
                    fork_name,
                    parent,
                    tenant_max_machines,
                );
                if committed.is_err() {
                    let _ = std::fs::remove_dir_all(&staging);
                }
                committed
            }
            Err(err) => {
                let _ = std::fs::remove_dir_all(&staging);
                Err(err)
            }
        }
    }

    async fn fork_into_staging(
        &self,
        parent: &MachineRecord,
        staging: &Path,
    ) -> Result<(), String> {
        self.store
            .hydrate_fork_workspace(&parent.name, &staging.join(MACHINE_WORKSPACE_SUBDIR))?;
        match parent.backend {
            MachineBackend::Microvm => self.fork_microvm_artifacts(parent, staging).await,
            MachineBackend::Container => self.fork_container_bundle(parent, staging),
            MachineBackend::Process => Ok(()),
        }
    }

    /// Live-fork a running MicroVM's snapshot artifacts into staging.
    /// Refuses non-running sources fail-closed.
    async fn fork_microvm_artifacts(
        &self,
        parent: &MachineRecord,
        staging: &Path,
    ) -> Result<(), String> {
        if parent.state != MachineState::Running {
            return Err(format!(
                "cannot live-fork machine {:?}: state is {:?}, need running",
                parent.name, parent.state
            ));
        }
        let slot = self.slot_path(&parent.name);
        let socket = slot.join(MACHINE_RUN_SUBDIR).join(MACHINE_API_SOCK);
        if !socket.exists() {
            return Err(format!(
                "cannot live-fork machine {:?}: API socket is missing",
                parent.name
            ));
        }
        let rootfs = slot.join(RELATIVE_ROOTFS);
        let rootfs_opt = if rootfs.is_file() {
            Some(rootfs.as_path())
        } else {
            None
        };
        let artifacts = FirecrackerClient::new(socket)
            .live_fork_snapshot(staging, rootfs_opt)
            .await?;
        // Lineage attestation: the fork's generation id travels
        // with the artifacts and the boot-time reseed frame.
        if let Some(vmgenid) = artifacts.vmgenid.as_deref() {
            eprintln!(
                "runner: machine {:?} fork generation {vmgenid}",
                parent.name
            );
        }
        Ok(())
    }

    /// Fork a container bundle: the source slot's `rootfs/` subtree
    /// is CoW-cloned next to the already-hydrated workspace.
    fn fork_container_bundle(&self, parent: &MachineRecord, staging: &Path) -> Result<(), String> {
        let src = self.slot_path(&parent.name).join(MACHINE_BUNDLE_SUBDIR);
        if src.is_dir() {
            cow_clone_tree(&src, &staging.join(MACHINE_BUNDLE_SUBDIR))
                .map_err(|e| format!("fork container bundle: {e}"))?;
        }
        Ok(())
    }

    /// Boot a freshly committed MicroVM fork from its snapshot
    /// artifacts with the fork's distinct vsock UDS and CID, and
    /// mint the fresh CSPRNG seed + `<fork_name>` hostname the
    /// caller injects on first exec.
    pub async fn boot_forked_microvm(
        &self,
        fork_name: &str,
        firecracker_bin: &Path,
        kernel_path: &Path,
    ) -> Result<ForkBoot, String> {
        let fork = self.store.load_machine(fork_name)?;
        if fork.backend != MachineBackend::Microvm {
            return Err(format!(
                "machine {fork_name:?} is not a microvm fork target"
            ));
        }
        if fork.state != MachineState::Created {
            return Err(format!(
                "machine {fork_name:?} is {:?}, need a fresh created fork to boot",
                fork.state
            ));
        }
        let slot = self.slot_path(fork_name);
        let snapshot = slot.join("snapshot.json");
        let mem = slot.join("vm.mem");
        if !snapshot.is_file() || !mem.is_file() {
            return Err(format!(
                "machine {fork_name:?} has no fork snapshot artifacts to boot"
            ));
        }
        let run = slot.join(MACHINE_RUN_SUBDIR);
        std::fs::create_dir_all(&run).map_err(|e| format!("create fork run dir: {e}"))?;
        let vsock_uds = run.join(MACHINE_VSOCK_UDS);
        let mut config = MicroVmConfig::new(
            run.join(MACHINE_API_SOCK),
            kernel_path.to_path_buf(),
            slot.join(RELATIVE_ROOTFS),
            vsock_uds.clone(),
        );
        config.vsock_cid = fork.vsock_cid;
        config.vcpu_count = u8::try_from(fork.vcpu_count)
            .map_err(|_| format!("machine {fork_name:?} vcpu_count exceeds 255"))?;
        config.mem_size_mib = usize::try_from(fork.mem_size_mib)
            .map_err(|_| format!("machine {fork_name:?} mem_size_mib overflows"))?;
        if let Some(template) = self.config.microvm_cpu_template.as_deref() {
            // Re-validated at boot so a hand-edited config that
            // skipped `validate()` still fails closed here.
            crate::microvm::validate_cpu_template(template)?;
            config = config.with_cpu_template(template);
        }
        if self.config.microvm_pin_vcpus {
            let topo = detect_extended_topology()
                .map_err(|e| format!("microvm vcpu pinning needs host topology: {e}"))?;
            let pins = select_pinned_cpus(&topo, config.vcpu_count)?;
            config = config.with_vcpu_pins(pins);
        }
        let mut supervisor = MicroVmSupervisor::new(config).with_persistent_run_dir(slot.clone());
        supervisor
            .launch_restored(firecracker_bin, &snapshot, &mem, &vsock_uds)
            .await?;
        // Isolation attestation: resolve the microVM default
        // posture (vsock mux, no host bridge) and log the
        // selected backend. Open mode — an unresolvable host
        // still boots (the guest has no L3 either way); strict
        // callers resolve with `strict = true` themselves.
        match crate::network::resolve_network_policy(
            &default_microvm_network_profile(),
            &crate::egress::probe_host_caps(),
            false,
        ) {
            Ok(resolved) => eprintln!(
                "runner: machine {fork_name:?} network backend={:?} enforced={}",
                resolved.backend, resolved.enforced
            ),
            Err(err) => eprintln!("runner: machine {fork_name:?} network unresolved ({err})"),
        }
        self.store.update_state(fork_name, MachineState::Running)?;
        Ok(ForkBoot {
            supervisor,
            entropy_seed_b64: fresh_entropy_seed_b64(),
            instance_hostname: fork_name.to_string(),
        })
    }

    /// Run one command inside a machine slot and capture the result.
    ///
    /// Process machines execute confined to `<slot>/workspace` with
    /// the record env merged under the caller's env. Container and
    /// MicroVM machines must be `Running`: container execs ride the
    /// persistent container, microvm execs dispatch over vsock to
    /// the guest agent (carrying the record env, `pty`, and profile
    /// services when the record and operator config both allow
    /// them). Offline supervisors fail closed with an actionable
    /// error, never a faked success.
    pub async fn exec_in_machine(
        &self,
        name: &str,
        opts: &MachineExecOptions,
    ) -> Result<MachineExecOutput, String> {
        validate_machine_exec(opts.timeout.as_secs(), &opts.argv)?;
        let record = self.store.load_machine(name)?;
        match record.backend {
            MachineBackend::Process => self.exec_in_process(&record, opts).await,
            MachineBackend::Container => self.exec_in_container(&record, opts).await,
            MachineBackend::Microvm => self.exec_in_microvm(&record, opts).await,
        }
    }

    async fn exec_in_process(
        &self,
        record: &MachineRecord,
        opts: &MachineExecOptions,
    ) -> Result<MachineExecOutput, String> {
        if opts.pty.is_some() {
            return Err("process-tier exec captures pipes and cannot allocate a pty".to_string());
        }
        let workspace = self.slot_path(&record.name).join(MACHINE_WORKSPACE_SUBDIR);
        let cwd = resolve_confined_cwd(&workspace, opts.cwd.as_deref())?;
        // Workspace/cwd record for the child, on by default: the
        // computed pairs go first so an explicit caller override
        // (appended last) wins over them.
        let mut extra = vec![
            (
                "RUNNER_MACHINE_WORKSPACE".to_string(),
                workspace.display().to_string(),
            ),
            ("RUNNER_MACHINE_CWD".to_string(), cwd.display().to_string()),
        ];
        extra.extend(opts.env.iter().cloned());
        let env = sanitize_exec_env(&record.env, &extra)?;
        let mut cmd = tokio::process::Command::new(&opts.argv[0]);
        cmd.args(&opts.argv[1..])
            .current_dir(&cwd)
            .envs(env)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
        let child = cmd
            .spawn()
            .map_err(|e| format!("machine {:?} exec spawn failed: {e}", record.name))?;
        match tokio::time::timeout(opts.timeout, child.wait_with_output()).await {
            Ok(Ok(output)) => Ok(MachineExecOutput {
                code: output.status.code().unwrap_or(1),
                stdout: output.stdout,
                stderr: output.stderr,
                timed_out: false,
            }),
            Ok(Err(e)) => Err(format!("machine {:?} exec wait failed: {e}", record.name)),
            // Timeout drops the `wait_with_output` future, whose
            // owned child kills itself via `kill_on_drop(true)`;
            // partial output is discarded with it.
            Err(_) => Ok(MachineExecOutput {
                code: EXEC_TIMEOUT_CODE,
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: true,
            }),
        }
    }

    async fn exec_in_container(
        &self,
        record: &MachineRecord,
        opts: &MachineExecOptions,
    ) -> Result<MachineExecOutput, String> {
        if record.state != MachineState::Running {
            return Err(format!(
                "machine {:?} is {:?}, need running for exec",
                record.name, record.state
            ));
        }
        let workspace = self.slot_path(&record.name).join(MACHINE_WORKSPACE_SUBDIR);
        let host_cwd = resolve_confined_cwd(&workspace, opts.cwd.as_deref())?;
        // The slot workspace bind-mounts at /workspace, so the
        // confined host path maps onto the same relative suffix
        // inside the container.
        let guest_cwd = match host_cwd.strip_prefix(&workspace) {
            Ok(rel) if rel.as_os_str().is_empty() => crate::oci::OCI_WORKDIR.to_string(),
            Ok(rel) => format!("{}/{}", crate::oci::OCI_WORKDIR, rel.to_string_lossy()),
            Err(_) => {
                return Err(format!(
                    "machine {:?} exec cwd escapes the workspace",
                    record.name
                ));
            }
        };
        if let Some(pty) = &opts.pty {
            // Dims are validated fail-closed; the runtime sizes the
            // exec tty itself (`exec` has no size flags).
            runner_guest_agent::validate_pty_spec(pty)?;
        }
        let env = sanitize_exec_env(&record.env, &opts.env)?;
        let runtime = crate::oci::probe_oci_runtime(None)?;
        let id = crate::oci::machine_container_id(&record.name)?;
        let out = crate::oci::exec_in_persistent_container(
            &runtime,
            &id,
            &opts.argv,
            &crate::oci::PersistentExecOptions {
                cwd: Some(guest_cwd),
                tty: opts.pty.is_some(),
                env: env
                    .iter()
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect(),
                timeout: opts.timeout,
            },
        )
        .await?;
        Ok(MachineExecOutput {
            code: out.code,
            stdout: out.stdout,
            stderr: out.stderr,
            timed_out: out.timed_out,
        })
    }

    async fn exec_in_microvm(
        &self,
        record: &MachineRecord,
        opts: &MachineExecOptions,
    ) -> Result<MachineExecOutput, String> {
        if record.state != MachineState::Running {
            return Err(format!(
                "machine {:?} is {:?}, need running for exec",
                record.name, record.state
            ));
        }
        if opts.cwd.is_some() {
            // The guest has no host-workspace mount contract in Part
            // 1, so a host-relative cwd would silently land in the
            // wrong tree: refuse rather than misplace the command.
            return Err("microvm exec does not take a host-relative cwd".to_string());
        }
        if let Some(pty) = &opts.pty {
            runner_guest_agent::validate_pty_spec(pty)?;
        }
        let vsock_uds = self
            .slot_path(&record.name)
            .join(MACHINE_RUN_SUBDIR)
            .join(MACHINE_VSOCK_UDS);
        if !vsock_uds.exists() {
            return Err(format!(
                "machine {:?} supervisor socket is offline ({} is missing); start the machine before exec",
                record.name,
                vsock_uds.display()
            ));
        }
        let env = sanitize_exec_env(&record.env, &opts.env)?;
        let services = self.profile_service_units(record)?;
        let request = runner_guest_agent::ExecRequest {
            pty: opts.pty,
            stdin_b64: None,
            argv: opts.argv.clone(),
            cwd: "/".to_string(),
            env,
            timeout_secs: opts.timeout.as_secs().max(1),
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services,
            stream_stdin: None,
            secret_proxy: None,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        match crate::vsock::dispatch(&vsock_uds, &request, opts.timeout, &mut stdout, &mut stderr)
            .await
        {
            Ok(code) => Ok(MachineExecOutput {
                code,
                stdout,
                stderr,
                timed_out: false,
            }),
            // Our own vsock timeout texts ("timed out ...") surface
            // as a timed-out capture with partial output; every
            // other dispatch failure is a hard error.
            Err(error) if error.contains("timed out") => Ok(MachineExecOutput {
                code: EXEC_TIMEOUT_CODE,
                stdout,
                stderr,
                timed_out: true,
            }),
            Err(error) => Err(error),
        }
    }

    /// Run one command over an already-connected persistent guest
    /// stream. Same confinement contract as the single-shot microvm
    /// path (running microvm slot, no host-relative cwd, validated
    /// `pty`, record env merged under caller env, profile services);
    /// the caller owns the [`VsockSession`](crate::vsock::VsockSession)
    /// lifecycle. Unknown machines, non-microvm backends, unrunning
    /// slots, and host-relative cwds fail closed without touching
    /// the session.
    pub async fn exec_in_microvm_session(
        &self,
        session: &mut crate::vsock::VsockSession,
        name: &str,
        opts: &MachineExecOptions,
    ) -> Result<MachineExecOutput, String> {
        validate_machine_exec(opts.timeout.as_secs(), &opts.argv)?;
        let record = self.store.load_machine(name)?;
        if record.backend != MachineBackend::Microvm {
            return Err(format!(
                "machine {:?} uses the {:?} backend: session exec needs a microvm",
                record.name, record.backend
            ));
        }
        if record.state != MachineState::Running {
            return Err(format!(
                "machine {:?} is {:?}, need running for exec",
                record.name, record.state
            ));
        }
        if opts.cwd.is_some() {
            // Same host-relative refusal as the single-shot path:
            // the guest has no workspace mount contract.
            return Err("microvm exec does not take a host-relative cwd".to_string());
        }
        if let Some(pty) = &opts.pty {
            runner_guest_agent::validate_pty_spec(pty)?;
        }
        let env = sanitize_exec_env(&record.env, &opts.env)?;
        let services = self.profile_service_units(&record)?;
        let request = runner_guest_agent::ExecRequest {
            pty: opts.pty,
            stdin_b64: None,
            argv: opts.argv.clone(),
            cwd: "/".to_string(),
            env,
            timeout_secs: opts.timeout.as_secs().max(1),
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services,
            stream_stdin: None,
            secret_proxy: None,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        match session
            .exec(&request, opts.timeout, &mut stdout, &mut stderr)
            .await
        {
            Ok(code) => Ok(MachineExecOutput {
                code,
                stdout,
                stderr,
                timed_out: false,
            }),
            // Same timeout text the single-shot path keys on.
            Err(error) if error.contains("timed out") => Ok(MachineExecOutput {
                code: EXEC_TIMEOUT_CODE,
                stdout,
                stderr,
                timed_out: true,
            }),
            Err(error) => Err(error),
        }
    }

    /// Resolve the vsock UDS path plus the guest request for a
    /// streaming interactive attach: running microvm slot, guest
    /// PTY sized by the caller, record env merged under an empty
    /// caller env, and profile services. Unknown machines,
    /// non-microvm backends, unrunning slots, offline
    /// supervisors, and invalid PTY specs fail closed without
    /// touching any session.
    pub fn microvm_attach_parts(
        &self,
        name: &str,
        shell: &str,
        pty: PtySpec,
        timeout: Duration,
    ) -> Result<(PathBuf, runner_guest_agent::ExecRequest), String> {
        let record = self.store.load_machine(name)?;
        if record.backend != MachineBackend::Microvm {
            return Err(format!(
                "machine {:?} uses the {:?} backend: streaming attach needs a microvm",
                record.name, record.backend
            ));
        }
        if record.state != MachineState::Running {
            return Err(format!(
                "machine {:?} is {:?}, need running for attach",
                record.name, record.state
            ));
        }
        runner_guest_agent::validate_pty_spec(&pty)?;
        if shell.trim().is_empty() {
            return Err("machine attach needs a shell".to_string());
        }
        let vsock_uds = self
            .slot_path(&record.name)
            .join(MACHINE_RUN_SUBDIR)
            .join(MACHINE_VSOCK_UDS);
        if !vsock_uds.exists() {
            return Err(format!(
                "machine {:?} supervisor socket is offline ({} is missing); start the machine before attach",
                record.name,
                vsock_uds.display()
            ));
        }
        let env = sanitize_exec_env(&record.env, &[])?;
        let services = self.profile_service_units(&record)?;
        Ok((
            vsock_uds,
            runner_guest_agent::ExecRequest {
                pty: Some(pty),
                stdin_b64: None,
                argv: vec![shell.to_string()],
                cwd: "/".to_string(),
                env,
                timeout_secs: timeout.as_secs().max(1),
                entropy_seed_b64: None,
                instance_hostname: None,
                keep_alive: None,
                services,
                stream_stdin: Some(true),
                secret_proxy: None,
            },
        ))
    }

    /// Resolve the vsock UDS path for a loopback port forward:
    /// running microvm slot, online supervisor. Unknown
    /// machines, non-microvm backends, unrunning slots, and
    /// offline supervisors fail closed without binding anything.
    pub fn microvm_port_parts(&self, name: &str) -> Result<PathBuf, String> {
        let record = self.store.load_machine(name)?;
        if record.backend != MachineBackend::Microvm {
            return Err(format!(
                "machine {:?} uses the {:?} backend: port forwarding needs a microvm",
                record.name, record.backend
            ));
        }
        if record.state != MachineState::Running {
            return Err(format!(
                "machine {:?} is {:?}, need running for port forwarding",
                record.name, record.state
            ));
        }
        let vsock_uds = self
            .slot_path(&record.name)
            .join(MACHINE_RUN_SUBDIR)
            .join(MACHINE_VSOCK_UDS);
        if !vsock_uds.exists() {
            return Err(format!(
                "machine {:?} supervisor socket is offline ({} is missing); start the machine before port forwarding",
                record.name,
                vsock_uds.display()
            ));
        }
        Ok(vsock_uds)
    }

    /// Resolve the vsock UDS path plus the mux hello for a
    /// sleep-proof multiplexed attach: running microvm slot, online
    /// supervisor, validated client id and PTY size. Unknown
    /// machines, non-microvm backends, unrunning slots, offline
    /// supervisors, and invalid ids/sizes fail closed without
    /// touching any session. The cursor starts fresh (`0, 0`);
    /// reconnects advance it.
    pub fn microvm_mux_attach_parts(
        &self,
        name: &str,
        client_id: &str,
        cols: u16,
        rows: u16,
        pane: Option<u16>,
        read_only: bool,
    ) -> Result<(PathBuf, crate::vsock::MuxHelloParams), String> {
        let record = self.store.load_machine(name)?;
        if record.backend != MachineBackend::Microvm {
            return Err(format!(
                "machine {:?} uses the {:?} backend: mux attach needs a microvm",
                record.name, record.backend
            ));
        }
        if record.state != MachineState::Running {
            return Err(format!(
                "machine {:?} is {:?}, need running for attach",
                record.name, record.state
            ));
        }
        if client_id.is_empty() || client_id.len() > runner_guest_agent::mux::CLIENT_ID_MAX {
            return Err(format!(
                "mux client_id must be 1..={} bytes",
                runner_guest_agent::mux::CLIENT_ID_MAX
            ));
        }
        runner_guest_agent::validate_pty_spec(&runner_guest_agent::PtySpec { cols, rows })?;
        let vsock_uds = self
            .slot_path(&record.name)
            .join(MACHINE_RUN_SUBDIR)
            .join(MACHINE_VSOCK_UDS);
        if !vsock_uds.exists() {
            return Err(format!(
                "machine {:?} supervisor socket is offline ({} is missing); start the machine before attach",
                record.name,
                vsock_uds.display()
            ));
        }
        Ok((
            vsock_uds,
            crate::vsock::MuxHelloParams {
                client_id: client_id.to_string(),
                read_only,
                cols,
                rows,
                pane,
                last_gen: 0,
                last_seq: 0,
            },
        ))
    }

    /// Profile service units for a microvm exec request: only when
    /// the record enables services AND the operator config allows
    /// them; anything else (including a profile that resolves to no
    /// units) yields an empty vec, never an error.
    fn profile_service_units(
        &self,
        record: &MachineRecord,
    ) -> Result<Vec<runner_guest_agent::GuestServiceUnit>, String> {
        if !(record.services_enabled && self.config.allow_services) {
            return Ok(Vec::new());
        }
        let resolved = crate::profiles::resolve_profile(
            record.profile,
            record.backend,
            &self.config,
            record.gpu_count,
            record.gpu_sku.as_deref(),
        )?;
        Ok(resolved
            .services
            .iter()
            .map(|unit| runner_guest_agent::GuestServiceUnit {
                name: unit.name.clone(),
                argv: unit.argv.clone(),
                cwd: unit.cwd.clone(),
                restart_on_exit: unit.restart_on_exit,
            })
            .collect())
    }

    /// Drive a lifecycle transition, bridging the store state with
    /// the real container runtime for start/pause/resume/stop.
    /// Process and MicroVM backends, and containers without a
    /// discoverable runtime or a provisioned slot rootfs (unit
    /// tests), update metadata only; a discovered runtime whose
    /// control call fails propagates the error with no state
    /// change.
    pub async fn control_persistent_machine(
        &self,
        name: &str,
        action: MachineControlAction,
    ) -> Result<MachineRecord, String> {
        self.control_persistent_machine_with_probe(name, action, &|| {
            crate::oci::probe_oci_runtime(None)
        })
        .await
    }

    async fn control_persistent_machine_with_probe(
        &self,
        name: &str,
        action: MachineControlAction,
        probe_runtime: &(dyn Fn() -> Result<PathBuf, String> + Send + Sync),
    ) -> Result<MachineRecord, String> {
        let record = self.store.load_machine(name)?;
        if action == MachineControlAction::Remove {
            if record.backend == MachineBackend::Container
                && matches!(record.state, MachineState::Running | MachineState::Paused)
            {
                // Best-effort stop first so `rm` never orphans a
                // live container; a failed stop fails the remove.
                if let Ok(runtime) = probe_runtime() {
                    crate::oci::stop_persistent_container(
                        &runtime,
                        &crate::oci::machine_container_id(&record.name)?,
                    )
                    .await?;
                }
            }
            self.store.remove_machine(name)?;
            return Ok(record);
        }
        let target = check_control_transition(record.state, action)?;
        if record.backend == MachineBackend::Container && action == MachineControlAction::Start {
            // Real boot when a runtime is discovered AND the slot
            // carries a provisioned rootfs; metadata-only otherwise
            // (unit tests without OCI fixtures stay green). A start
            // that runs and fails propagates fail-closed with no
            // state change.
            if let (Ok(runtime), Some(rootfs)) =
                (probe_runtime(), slot_rootfs_dir(&self.slot_path(name)))
            {
                let spec = self.persistent_start_spec(&record, &rootfs)?;
                let id = crate::oci::machine_container_id(&record.name)?;
                crate::oci::start_persistent_container(&runtime, &id, &spec).await?;
                // Post-start hardware enforcement, only when the
                // spec carries placement: resolve the init pid,
                // open its live slice, and apply. Unset
                // placements no-op (no pid query, no writes).
                // `cpu.max` quota follows the record's declared
                // vCPUs (100 = one CPU, capped at ten) with the
                // spec's low-latency period: never a blind
                // single-CPU cap.
                let quota_pct = record.vcpu_count.max(1).saturating_mul(100).min(1000);
                let placement = crate::oci::SlicePlacement {
                    cpuset_cpus: spec.cpuset_cpus.clone(),
                    cpuset_mems: spec.cpuset_mems.clone(),
                    cpu_max: spec.cpu_period_us.map(|period_us| (quota_pct, period_us)),
                    dmem_limit: spec.dmem_limit.clone(),
                    memory_high_bytes: spec.memory_high_bytes,
                    memory_swap_max_mb: spec.memory_swap_max_mb,
                    memory_oom_group: spec.memory_oom_group,
                };
                if placement.any() {
                    let pid = crate::oci::persistent_container_pid(&runtime, &id).await?;
                    let slice = runner_core::governor::cgroup::CgroupSlice::for_pid(pid)?;
                    crate::oci::apply_slice_placement(&slice, &placement, Some(pid))?;
                }
            }
        }
        if record.backend == MachineBackend::Container
            && !matches!(action, MachineControlAction::Start)
        {
            if let Ok(runtime) = probe_runtime() {
                let id = crate::oci::machine_container_id(&record.name)?;
                match action {
                    MachineControlAction::Pause => {
                        crate::oci::pause_persistent_container(&runtime, &id).await?;
                    }
                    MachineControlAction::Resume => {
                        crate::oci::resume_persistent_container(&runtime, &id).await?;
                    }
                    MachineControlAction::Stop => {
                        crate::oci::stop_persistent_container(&runtime, &id).await?;
                    }
                    _ => {}
                }
            }
        }
        self.store.update_state(name, target)
    }

    /// Build the persistent-container spec for a container `Start`:
    /// slot workspace bind (mounted at `OCI_WORKDIR` by the
    /// starter), idle entrypoint, validated record env, cgroup
    /// limits, CDI GPU requests, and the service gate. A
    /// userns-root record without configured subordinate ids fails
    /// closed rather than booting a weaker mapping.
    fn persistent_start_spec(
        &self,
        record: &MachineRecord,
        rootfs: &Path,
    ) -> Result<crate::oci::PersistentContainerSpec, String> {
        let userns_root = match record.root_access {
            RootMode::UserNsRoot => {
                if !self.config.allow_userns_subids {
                    return Err(format!(
                        "machine {:?} needs userns-root but \
                         sandbox.machines.allow_userns_subids is off",
                        record.name
                    ));
                }
                match (self.config.subuid_start, self.config.subgid_start) {
                    (Some(uid), Some(gid)) => Some((uid, gid, self.config.subid_count)),
                    _ => {
                        return Err(format!(
                            "machine {:?} needs userns-root subordinate ids \
                             (subuid_start/subgid_start)",
                            record.name
                        ));
                    }
                }
            }
            RootMode::Unprivileged | RootMode::GuestRoot => None,
        };
        // Re-validate the record env through the exec merger so a
        // hand-edited `=`/NUL key can never corrupt the bundle env.
        let merged = sanitize_exec_env(&record.env, &[])?;
        let slot = self.slot_path(&record.name);
        let (cpu_weight, memory_max) = container_start_limits(record);
        let mut env: Vec<String> = merged
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        // Advertise the cgroup caps to the job (additive: record
        // keys keep their values, caps append after). Operator
        // overrides win: skip cap keys the record already sets
        // so OCI `process.env` never carries duplicates.
        for (key, value) in crate::oci::runtime_memory_env(memory_max, Some(cpu_weight)) {
            if !merged.iter().any(|(record_key, _)| record_key == key) {
                env.push(format!("{key}={value}"));
            }
        }
        Ok(crate::oci::PersistentContainerSpec {
            bundle_dir: slot.join("bundle"),
            rootfs_dir: rootfs.to_path_buf(),
            workspace_host: slot.join(MACHINE_WORKSPACE_SUBDIR),
            env,
            entrypoint: vec!["sleep".to_string(), "infinity".to_string()],
            userns_root,
            services_enabled: record.services_enabled && self.config.allow_services,
            gpus: container_start_gpus(record),
            strict_devices: self.config.strict_hw_slices,
            cdi_dirs: None,
            limits: Some(container_start_limits(record)),
            no_network: false,
            // Unset: the record carries no cpuset/period/dmem
            // request, so bundles stay byte-identical and the
            // post-start enforcer below no-ops. A future
            // scheduler sets these fields to place slices.
            cpuset_cpus: None,
            cpuset_mems: None,
            cpu_period_us: None,
            dmem_limit: None,
            memory_reservation_bytes: None,
            memory_swap_bytes: None,
            memory_high_bytes: None,
            memory_swap_max_mb: None,
            memory_oom_group: false,
        })
    }
}

/// Provisioned slot rootfs for a container `Start`
/// (`slot/rootfs/`): `None` keeps `Start` metadata-only.
fn slot_rootfs_dir(slot: &Path) -> Option<PathBuf> {
    let rootfs = slot.join(MACHINE_BUNDLE_SUBDIR);
    rootfs.is_dir().then_some(rootfs)
}

/// cgroup v2 limits for a container `Start`: CPU weight scales with
/// the record vcpus (100 per vcpu, the cgroup default per core),
/// memory is the record reservation in bytes. Clamped into the
/// bundle-accepted ranges so hand-edited records fail safe.
fn container_start_limits(record: &MachineRecord) -> (u64, u64) {
    let cpu_weight = (record.vcpu_count as u64)
        .saturating_mul(100)
        .clamp(1, 10000);
    let memory_max = record
        .mem_size_mib
        .saturating_mul(1024 * 1024)
        .clamp(1, i64::MAX as u64);
    (cpu_weight, memory_max)
}

/// CDI GPU requests for a container `Start`: bare device indices,
/// resolved vendor-agnostically by the CDI selector (a `kind=name`
/// pin needs a vendor the record never carries). Empty when the
/// record wants no GPUs, skipping device resolution entirely.
fn container_start_gpus(record: &MachineRecord) -> Vec<String> {
    (0..record.gpu_count)
        .map(|index| index.to_string())
        .collect()
}

/// Exit code for a timed-out machine exec (the `timeout(1)`
/// convention; `timed_out` disambiguates from exit 124).
const EXEC_TIMEOUT_CODE: i32 = 124;

/// Deterministically pick `count` host CPUs for vCPU pinning:
/// Performance and Standard classes first (shared L3 / NUMA
/// locality wins inside a class), Efficiency next, and
/// LowPowerEfficiency last. The pick is validated by
/// [`microvm::validate_vcpu_pins`](crate::microvm::validate_vcpu_pins),
/// so short topologies and unknown hosts fail closed.
/// Default network posture for persistent microVM sandboxes:
/// [`NetworkProfile::PrivateVnet`](crate::network::NetworkProfile)
/// — the guest gets no L3 interface and no host bridge (the
/// supervisor configures no TAP device), only the vsock-mux
/// command channel.
pub fn default_microvm_network_profile() -> crate::network::NetworkProfile {
    crate::network::NetworkProfile::PrivateVnet
}

pub fn select_pinned_cpus(topo: &ExtendedCpuTopology, count: u8) -> Result<Vec<usize>, String> {
    fn rank(class: CoreClass) -> u32 {
        match class {
            CoreClass::Performance | CoreClass::Standard => 0,
            CoreClass::Efficiency => 1,
            CoreClass::LowPowerEfficiency => 2,
        }
    }
    fn class_of(topo: &ExtendedCpuTopology, cpu: u32) -> CoreClass {
        topo.class_by_cpu
            .iter()
            .find(|(id, _)| *id == cpu)
            .map(|(_, class)| *class)
            .unwrap_or(CoreClass::Standard)
    }
    fn cluster_of(topo: &ExtendedCpuTopology, cpu: u32) -> usize {
        topo.l3_clusters
            .iter()
            .position(|cluster| cluster.contains(&cpu))
            .unwrap_or(usize::MAX)
    }
    fn numa_of(topo: &ExtendedCpuTopology, cpu: u32) -> u32 {
        topo.numa_nodes
            .iter()
            .find(|(_, members)| members.contains(&cpu))
            .map(|(node, _)| *node)
            .unwrap_or(u32::MAX)
    }
    if topo.logical == 0 {
        return Err("vcpu pinning needs a known host CPU count".to_string());
    }
    if count == 0 {
        return Err("vcpu pinning needs at least one vCPU".to_string());
    }
    if u32::from(count) > topo.logical {
        return Err(format!(
            "vcpu pinning wants {count} CPUs but the host only has {}",
            topo.logical
        ));
    }
    let mut cpus: Vec<u32> = (0..topo.logical).collect();
    cpus.sort_by_key(|cpu| {
        (
            rank(class_of(topo, *cpu)),
            numa_of(topo, *cpu),
            cluster_of(topo, *cpu),
            *cpu,
        )
    });
    let pins: Vec<usize> = cpus
        .into_iter()
        .take(usize::from(count))
        .map(|cpu| cpu as usize)
        .collect();
    crate::microvm::validate_vcpu_pins(&pins, count, topo.logical as usize)?;
    Ok(pins)
}

/// Plan one hardware-isolated GPU slice for a slice-constrained
/// launch: `vram_mib == 0` is a GPU-less launch (`Ok(None)`,
/// no inventory consulted, so legacy GPU/GPU-less unit tests
/// need no CDI fixtures); otherwise
/// [`plan_gpu_slice_fit`] runs with
/// [`DEFAULT_SLICE_HEADROOM_MIB`] and strict gating unless
/// `strict_hw_slices` is off (`advisory_ok`). Profile misses,
/// oversized requests, and strict-mode soft-only inventories
/// fail closed.
pub fn validate_or_plan_gpu_slice(
    vram_mib: u64,
    slice_profile: Option<&str>,
    strict_hw_slices: bool,
    slices: &[SliceCandidate],
) -> Result<Option<SliceCandidate>, String> {
    if vram_mib == 0 {
        return Ok(None);
    }
    plan_gpu_slice_fit(
        vram_mib,
        slice_profile,
        DEFAULT_SLICE_HEADROOM_MIB,
        !strict_hw_slices,
        slices,
    )
    .map(Some)
}

/// One command to run inside a machine slot.
#[derive(Debug, Clone)]
pub struct MachineExecOptions {
    pub argv: Vec<String>,
    /// Workspace-relative working directory (`None` is the
    /// workspace root). Refused when absolute or escaping.
    pub cwd: Option<String>,
    /// Caller env overlaid on the record env (caller wins).
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
    /// Request a PTY (microvm guest PTY, container `-t`); the
    /// process tier refuses PTY execs fail-closed.
    pub pty: Option<PtySpec>,
}

/// Captured result of one machine exec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineExecOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// Resolve an exec cwd inside `workspace`: `None` is the workspace
/// root; `Some` must be workspace-relative (absolute paths and
/// `..` escapes refuse fail-closed). Every path from the resolved
/// cwd up through the workspace must exist as a non-symlink
/// directory, so a swapped symlink can never redirect the command.
pub fn resolve_confined_cwd(workspace: &Path, cwd: Option<&str>) -> Result<PathBuf, String> {
    let mut resolved = workspace.to_path_buf();
    if let Some(cwd) = cwd {
        if cwd.trim().is_empty() {
            return Err("machine exec cwd must not be blank".to_string());
        }
        let requested = Path::new(cwd);
        if requested.is_absolute() {
            return Err(format!(
                "machine exec cwd must be workspace-relative, got {cwd:?}"
            ));
        }
        for component in requested.components() {
            match component {
                std::path::Component::Normal(part) => resolved.push(part),
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    resolved.pop();
                    // `pop` past the workspace root leaves a prefix
                    // outside it; the ladder below re-verifies.
                    if resolved != *workspace && !resolved.starts_with(workspace) {
                        return Err(format!("machine exec cwd escapes the workspace: {cwd:?}"));
                    }
                }
                std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                    return Err(format!(
                        "machine exec cwd must be workspace-relative, got {cwd:?}"
                    ));
                }
            }
        }
    }
    // Non-symlink directory ladder from the cwd up to the workspace.
    let mut cursor = resolved.as_path();
    loop {
        let meta = std::fs::symlink_metadata(cursor)
            .map_err(|e| format!("machine exec cwd is not usable ({}): {e}", cursor.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "machine exec cwd must not cross a symlink: {}",
                cursor.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "machine exec cwd is not a directory: {}",
                cursor.display()
            ));
        }
        if cursor == workspace {
            break;
        }
        cursor = cursor.parent().ok_or_else(|| {
            format!(
                "machine exec cwd escapes the workspace: {}",
                resolved.display()
            )
        })?;
        if cursor != workspace && !cursor.starts_with(workspace) {
            return Err(format!(
                "machine exec cwd escapes the workspace: {}",
                resolved.display()
            ));
        }
    }
    Ok(resolved)
}

/// Merge record env under caller env (caller wins) and validate
/// every pair: keys must be non-empty without `=`/NUL (a `Command`
/// env key with either panics), values must not carry NUL.
pub fn sanitize_exec_env(
    record_env: &HashMap<String, String>,
    extra: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    let mut merged: HashMap<String, String> = record_env.clone();
    for (key, value) in extra {
        merged.insert(key.clone(), value.clone());
    }
    for (key, value) in &merged {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(format!("machine exec env has a bad key: {key:?}"));
        }
        if value.contains('\0') {
            return Err(format!("machine exec env value has a NUL: {key}"));
        }
    }
    let mut out: Vec<(String, String)> = merged.into_iter().collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Clamp PTY dimensions into the guest-accepted `1..=512` range
/// (pure; Part 2 host attach sizes its PTY through this).
pub fn clamp_pty_size(cols: u16, rows: u16) -> PtySpec {
    PtySpec {
        cols: cols.clamp(1, 512),
        rows: rows.clamp(1, 512),
    }
}

/// Host terminal size as a PTY spec for `machine attach`: reads
/// `TIOCGWINSZ` from stdout, falling back to 80x24 when stdout is
/// not a terminal (pipes, CI) or the ioctl fails. Always clamped
/// into the guest-accepted range via [`clamp_pty_size`].
#[cfg(unix)]
pub fn host_winsize_pty_spec() -> PtySpec {
    let (mut cols, mut rows) = (80u16, 24u16);
    let mut winsize: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `winsize` is a plain repr(C) struct; `TIOCGWINSZ`
    // only writes it on success.
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut winsize) } == 0 {
        if winsize.ws_col > 0 {
            cols = winsize.ws_col;
        }
        if winsize.ws_row > 0 {
            rows = winsize.ws_row;
        }
    }
    clamp_pty_size(cols, rows)
}

/// Platforms without POSIX winsize always size attach at 80x24.
#[cfg(windows)]
pub fn host_winsize_pty_spec() -> PtySpec {
    PtySpec { cols: 80, rows: 24 }
}

/// How a mux attach rides out host sleep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachSurvivalMode {
    /// Suspend on `PreparingSleep`, reconnect on `Resumed` (needs a
    /// power channel; panes never die on sleep).
    Resilient,
    /// Detach without parking (no power channel; panes still
    /// survive server-side for a later rejoin).
    ExitOnSleep,
}

impl AttachSurvivalMode {
    /// Subscribe to power transitions for this mode. `Resilient`
    /// starts the watcher; `ExitOnSleep` and unsupported platforms
    /// yield `None`, and the drive runs unparked.
    pub fn power_channel(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<runner_core::power::PowerEvent>> {
        match self {
            AttachSurvivalMode::Resilient => {
                runner_core::power::start().map(|watcher| watcher.subscribe())
            }
            AttachSurvivalMode::ExitOnSleep => None,
        }
    }
}

/// RAII host terminal guard: saves the termios of `fd` on creation
/// and restores it on drop, so a PTY session that puts the host
/// terminal raw can never leak the raw mode.
#[cfg(unix)]
pub struct PtyTermiosGuard {
    fd: std::os::unix::io::RawFd,
    saved: libc::termios,
}

#[cfg(unix)]
impl PtyTermiosGuard {
    pub fn new(fd: std::os::unix::io::RawFd) -> Result<Self, String> {
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(format!(
                "pty termios save failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { fd, saved })
    }

    /// Put the terminal raw (no echo, no line discipline), then
    /// verify the mode actually landed: a half-raw terminal mangles
    /// the whole attach (keys echo, Ctrl-C dies). Any verification
    /// failure restores the saved mode and errors.
    pub fn make_raw(&self) -> Result<(), String> {
        let mut raw = self.saved;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &raw) } != 0 {
            return Err(format!(
                "pty termios raw failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut check: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(self.fd, &mut check) } != 0 {
            self.restore();
            return Err(format!(
                "pty termios verify failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if check.c_lflag & (libc::ISIG | libc::ICANON | libc::ECHO) != 0 {
            self.restore();
            return Err("pty termios refused raw mode (ISIG/ICANON/ECHO stuck)".to_string());
        }
        Ok(())
    }

    /// Restore the saved mode (best effort; drop path ignores errors).
    fn restore(&self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
        }
    }
}

/// Mode-reset program emitted to the host terminal when a raw PTY
/// session ends: SGR reset, cursor visible, alt screen off. Guards
/// against panes that die mid-fullscreen and orphan the modes on an
/// otherwise healthy terminal.
#[cfg(unix)]
pub const ORPHAN_MODE_RESET: &[u8] = b"\x1b[0m\x1b[?25h\x1b[?1049l";

#[cfg(unix)]
impl Drop for PtyTermiosGuard {
    fn drop(&mut self) {
        self.restore();
        // Best effort on a live terminal only: pipes and files must
        // never see these bytes.
        if unsafe { libc::isatty(self.fd) } == 1 {
            let mut written = 0;
            while written < ORPHAN_MODE_RESET.len() {
                let rc = unsafe {
                    libc::write(
                        self.fd,
                        ORPHAN_MODE_RESET[written..].as_ptr() as *const libc::c_void,
                        ORPHAN_MODE_RESET.len() - written,
                    )
                };
                if rc <= 0 {
                    break;
                }
                written += rc as usize;
            }
        }
    }
}

/// Windows has no POSIX termios; the guard always fails closed.
#[cfg(windows)]
pub struct PtyTermiosGuard {
    _private: (),
}

#[cfg(windows)]
impl PtyTermiosGuard {
    pub fn new(_fd: i32) -> Result<Self, String> {
        Err("pty termios guard is unsupported on Windows".to_string())
    }

    pub fn make_raw(&self) -> Result<(), String> {
        Err("pty termios guard is unsupported on Windows".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runner_core::fs::machine::WorkloadProfile;

    #[test]
    fn microvm_default_network_is_private_vnet() {
        assert_eq!(
            default_microvm_network_profile(),
            crate::network::NetworkProfile::PrivateVnet
        );
        // The default resolves to the vsock mux on a mux-capable
        // host, with no host bridge implied anywhere.
        let caps = crate::egress::HostCaps {
            vsock_mux: true,
            ..crate::egress::HostCaps::default()
        };
        let resolved =
            crate::network::resolve_network_policy(&default_microvm_network_profile(), &caps, true)
                .unwrap();
        assert_eq!(resolved.backend, crate::network::NetworkBackend::VsockMux);
        assert!(resolved.enforced);
    }

    /// Dial once the listener is accepting. `bind` publishes the socket
    /// path before `listen`, so a connect that waits only for
    /// `path.exists()` can still see `NotFound` or `ConnectionRefused`.
    #[cfg(unix)]
    async fn connect_unix_retry_async(path: &Path) -> tokio::net::UnixStream {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match tokio::net::UnixStream::connect(path).await {
                Ok(stream) => return stream,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "connect {} timed out: {err}",
                        path.display()
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => panic!("connect {}: {err}", path.display()),
            }
        }
    }

    fn runtime(tag: &str) -> (runner_core::test_support::TempDir, MachineRuntime) {
        let dir = runner_core::test_support::TempDir::new(tag).unwrap();
        let config = SandboxMachinesConfig {
            dir: Some(dir.path().join("machines")),
            ..SandboxMachinesConfig::default()
        };
        let runtime = MachineRuntime::open(&config).unwrap();
        (dir, runtime)
    }

    #[test]
    fn open_refuses_disabled_and_invalid_config() {
        let dir = runner_core::test_support::TempDir::new("rt-open").unwrap();
        let disabled = SandboxMachinesConfig {
            dir: Some(dir.path().join("m")),
            enabled: false,
            ..SandboxMachinesConfig::default()
        };
        assert!(MachineRuntime::open(&disabled).is_err());
        let nested_without_services = SandboxMachinesConfig {
            dir: Some(dir.path().join("m")),
            allow_nested_docker: true,
            ..SandboxMachinesConfig::default()
        };
        assert!(MachineRuntime::open(&nested_without_services).is_err());
    }

    #[tokio::test]
    async fn process_fork_end_to_end_with_parent_deletion() {
        let (_dir, runtime) = runtime("rt-proc-fork");
        runtime
            .create_machine(&NewMachineSpec::named(
                "base",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let workspace = runtime.slot_path("base").join("workspace");
        std::fs::write(workspace.join("notes.txt"), "keep").unwrap();

        let child = runtime.fork_machine("base", "child").await.unwrap();
        assert_eq!(child.parent_machine.as_deref(), Some("base"));
        assert_eq!(child.fork_generation, 1);
        let child_notes = runtime
            .slot_path("child")
            .join("workspace")
            .join("notes.txt");
        assert_eq!(std::fs::read_to_string(&child_notes).unwrap(), "keep");

        runtime.store().remove_machine("base").unwrap();
        assert_eq!(std::fs::read_to_string(&child_notes).unwrap(), "keep");
        assert!(runtime.store().load_machine("child").is_ok());
    }

    #[tokio::test]
    async fn container_fork_carries_bundle_rootfs() {
        let (_dir, runtime) = runtime("rt-ctr-fork");
        runtime
            .create_machine(&NewMachineSpec::named(
                "ctr",
                MachineBackend::Container,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let bundle = runtime.slot_path("ctr").join("rootfs");
        std::fs::create_dir_all(bundle.join("etc")).unwrap();
        std::fs::write(bundle.join("etc").join("os-release"), "x").unwrap();

        runtime.fork_machine("ctr", "ctr2").await.unwrap();
        assert!(runtime
            .slot_path("ctr2")
            .join("rootfs")
            .join("etc")
            .join("os-release")
            .is_file());
        assert!(runtime.slot_path("ctr2").join("workspace").is_dir());
    }

    #[tokio::test]
    async fn microvm_fork_refuses_non_running_and_rolls_back_staging() {
        let (_dir, runtime) = runtime("rt-uvm-refuse");
        runtime
            .create_machine(&NewMachineSpec::named(
                "vm",
                MachineBackend::Microvm,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let err = runtime.fork_machine("vm", "vm2").await.unwrap_err();
        assert!(err.contains("need running"), "{err}");
        // No slot published, no staging left behind.
        assert!(runtime.store().load_machine("vm2").is_err());
        let leftovers: Vec<_> = std::fs::read_dir(runtime.store().root())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(".staging-"))
            })
            .collect();
        assert!(leftovers.is_empty());
    }

    #[tokio::test]
    async fn boot_fork_refuses_without_artifacts_or_wrong_shape() {
        let (_dir, runtime) = runtime("rt-boot-refuse");
        runtime
            .create_machine(&NewMachineSpec::named(
                "proc",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let err = runtime
            .boot_forked_microvm("proc", Path::new("firecracker"), Path::new("vmlinux"))
            .await
            .err()
            .expect("wrong-backend boot must fail");
        assert!(err.contains("not a microvm"), "{err}");

        runtime
            .create_machine(&NewMachineSpec::named(
                "vm",
                MachineBackend::Microvm,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let err = runtime
            .boot_forked_microvm("vm", Path::new("firecracker"), Path::new("vmlinux"))
            .await
            .err()
            .expect("boot without artifacts must fail");
        assert!(err.contains("no fork snapshot artifacts"), "{err}");

        runtime
            .store()
            .update_state("vm", MachineState::Running)
            .unwrap();
        let err = runtime
            .boot_forked_microvm("vm", Path::new("firecracker"), Path::new("vmlinux"))
            .await
            .err()
            .expect("boot without artifacts must fail");
        assert!(err.contains("fresh created fork"), "{err}");
    }

    #[test]
    fn clamp_pty_size_bounds_dims() {
        assert_eq!(clamp_pty_size(0, 0), PtySpec { cols: 1, rows: 1 });
        assert_eq!(clamp_pty_size(80, 24), PtySpec { cols: 80, rows: 24 });
        assert_eq!(
            clamp_pty_size(9999, u16::MAX),
            PtySpec {
                cols: 512,
                rows: 512
            }
        );
    }

    // Guard restores the saved termios on drop: raw mode never leaks
    // past the guard. Skips when pty allocation is disallowed.
    #[cfg(unix)]
    #[test]
    fn pty_termios_guard_restores_mode() {
        let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        if master < 0 {
            eprintln!("skipping pty guard test: posix_openpt disallowed");
            return;
        }
        struct CloseOnDrop(std::os::unix::io::RawFd);
        impl Drop for CloseOnDrop {
            fn drop(&mut self) {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
        let _closer = CloseOnDrop(master);
        if unsafe { libc::grantpt(master) } != 0 || unsafe { libc::unlockpt(master) } != 0 {
            eprintln!("skipping pty guard test: grantpt/unlockpt disallowed");
            return;
        }
        let mut before: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(master, &mut before) }, 0);
        {
            let guard = PtyTermiosGuard::new(master).unwrap();
            guard.make_raw().unwrap();
            let mut raw: libc::termios = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::tcgetattr(master, &mut raw) }, 0);
            assert_eq!(raw.c_lflag & libc::ICANON, 0, "raw must clear ICANON");
        }
        let mut after: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(master, &mut after) }, 0);
        assert_eq!(after.c_iflag, before.c_iflag);
        assert_eq!(after.c_oflag, before.c_oflag);
        assert_eq!(after.c_lflag, before.c_lflag);
        assert!(PtyTermiosGuard::new(-1).is_err());
    }

    #[test]
    fn resolve_confined_cwd_pins_workspace() {
        let dir = runner_core::test_support::TempDir::new("rt-cwd").unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("sub")).unwrap();
        assert_eq!(resolve_confined_cwd(&workspace, None).unwrap(), workspace);
        assert_eq!(
            resolve_confined_cwd(&workspace, Some("sub")).unwrap(),
            workspace.join("sub")
        );
        assert_eq!(
            resolve_confined_cwd(&workspace, Some("sub/./..")).unwrap(),
            workspace
        );
        for bad in ["", "   ", "..", "../..", "sub/../../..", "/abs", "/"] {
            assert!(
                resolve_confined_cwd(&workspace, Some(bad)).is_err(),
                "cwd {bad:?} must fail"
            );
        }
        assert!(resolve_confined_cwd(&workspace, Some("missing")).is_err());
        std::fs::write(workspace.join("file.txt"), "x").unwrap();
        assert!(resolve_confined_cwd(&workspace, Some("file.txt")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_confined_cwd_refuses_symlinks() {
        let dir = runner_core::test_support::TempDir::new("rt-cwd-link").unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::os::unix::fs::symlink("/tmp", workspace.join("evil")).unwrap();
        let err = resolve_confined_cwd(&workspace, Some("evil")).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn sanitize_exec_env_merges_and_validates() {
        let record = HashMap::from([
            ("KEEP".to_string(), "record".to_string()),
            ("SHARED".to_string(), "record".to_string()),
        ]);
        let merged = sanitize_exec_env(
            &record,
            &[
                ("SHARED".to_string(), "caller".to_string()),
                ("ADD".to_string(), "new".to_string()),
            ],
        )
        .unwrap();
        assert_eq!(
            merged,
            vec![
                ("ADD".to_string(), "new".to_string()),
                ("KEEP".to_string(), "record".to_string()),
                ("SHARED".to_string(), "caller".to_string()),
            ]
        );
        for bad_key in ["", "HAS=EQUALS", "has\0nul"] {
            assert!(
                sanitize_exec_env(&record, &[(bad_key.to_string(), "v".to_string())]).is_err(),
                "key {bad_key:?} must fail"
            );
        }
        assert!(sanitize_exec_env(&record, &[("OK".to_string(), "has\0nul".to_string())]).is_err());
    }

    fn exec_opts(argv: Vec<&str>) -> MachineExecOptions {
        MachineExecOptions {
            argv: argv.into_iter().map(str::to_string).collect(),
            cwd: None,
            env: Vec::new(),
            timeout: Duration::from_secs(10),
            pty: None,
        }
    }

    fn hetero_topo() -> ExtendedCpuTopology {
        ExtendedCpuTopology {
            logical: 8,
            physical: 8,
            class_by_cpu: vec![
                (0, CoreClass::Performance),
                (1, CoreClass::Performance),
                (2, CoreClass::Performance),
                (3, CoreClass::Performance),
                (4, CoreClass::Efficiency),
                (5, CoreClass::Efficiency),
                (6, CoreClass::LowPowerEfficiency),
                (7, CoreClass::LowPowerEfficiency),
            ],
            sibling_count_by_cpu: Vec::new(),
            capacity_by_cpu: Vec::new(),
            l3_clusters: vec![vec![0, 1, 2, 3], vec![4, 5, 6, 7]],
            numa_nodes: vec![(0, vec![0, 1, 2, 3]), (1, vec![4, 5, 6, 7])],
            processor_groups: Vec::new(),
        }
    }

    #[test]
    fn pinned_cpus_prefer_performance_and_locality() {
        let topo = hetero_topo();
        assert_eq!(select_pinned_cpus(&topo, 2).unwrap(), vec![0, 1]);
        assert_eq!(select_pinned_cpus(&topo, 4).unwrap(), vec![0, 1, 2, 3]);
        // Spill crosses to Efficiency only after Performance is
        // exhausted, staying inside one L3/NUMA island first.
        assert_eq!(
            select_pinned_cpus(&topo, 6).unwrap(),
            vec![0, 1, 2, 3, 4, 5]
        );
        // Deterministic across calls.
        assert_eq!(
            select_pinned_cpus(&topo, 6).unwrap(),
            select_pinned_cpus(&topo, 6).unwrap()
        );
    }

    #[test]
    fn pinned_cpus_fail_closed_on_bad_counts() {
        let topo = hetero_topo();
        assert!(select_pinned_cpus(&topo, 0).is_err());
        assert!(select_pinned_cpus(&topo, 9).is_err());
        let bare = ExtendedCpuTopology::default();
        assert!(select_pinned_cpus(&bare, 1).is_err());
        // Homogeneous hosts (no class lists) pin the low CPUs.
        let homo = ExtendedCpuTopology {
            logical: 4,
            physical: 2,
            ..ExtendedCpuTopology::default()
        };
        assert_eq!(select_pinned_cpus(&homo, 2).unwrap(), vec![0, 1]);
    }

    fn slice(
        device: &str,
        kind: runner_core::governor::vram::SliceKind,
        vram_mib: u64,
        isolated: bool,
        profile: Option<&str>,
    ) -> SliceCandidate {
        SliceCandidate {
            device: device.to_string(),
            kind,
            vram_mib,
            isolated,
            profile: profile.map(str::to_string),
        }
    }

    #[test]
    fn gpu_slice_helper_skips_gpu_less_and_gates_strict() {
        use runner_core::governor::vram::SliceKind;
        // GPU-less launches never consult the inventory.
        assert_eq!(
            validate_or_plan_gpu_slice(0, None, true, &[]).unwrap(),
            None
        );
        let mig = slice(
            "cuda:0",
            SliceKind::Mig { gi: 1, ci: 0 },
            5120,
            true,
            Some("1g.5gb"),
        );
        let soft = slice(
            "cuda:1",
            SliceKind::WholeDevice { dmem_walled: false },
            8192,
            false,
            None,
        );
        // Strict: isolated best-fit wins (headroom applies).
        let picked = validate_or_plan_gpu_slice(4096, None, true, &[soft.clone(), mig.clone()])
            .unwrap()
            .unwrap();
        assert_eq!(picked.device, "cuda:0");
        // Strict soft-only inventory fails closed; advisory admits.
        assert!(validate_or_plan_gpu_slice(4096, None, true, std::slice::from_ref(&soft)).is_err());
        let picked = validate_or_plan_gpu_slice(4096, None, false, std::slice::from_ref(&soft))
            .unwrap()
            .unwrap();
        assert_eq!(picked.device, "cuda:1");
        // Profile pins and headroom math hold.
        assert!(validate_or_plan_gpu_slice(
            4096,
            Some("2g.10gb"),
            true,
            std::slice::from_ref(&mig)
        )
        .is_err());
        assert!(validate_or_plan_gpu_slice(8192, None, true, std::slice::from_ref(&soft)).is_err());
    }

    #[test]
    fn cpu_template_parity_with_sandbox_validator() {
        use runner_core::config::validate_microvm_cpu_template;
        let mut tokens = vec![
            "T2".to_string(),
            "V1N1".to_string(),
            "a-_0".to_string(),
            String::new(),
            "has space".to_string(),
            "a/b".to_string(),
            "x".repeat(64),
            "x".repeat(65),
        ];
        tokens.push("ü".to_string());
        for token in &tokens {
            assert_eq!(
                crate::microvm::validate_cpu_template(token).is_ok(),
                validate_microvm_cpu_template(token).is_ok(),
                "parity for {token:?}"
            );
        }
    }

    #[test]
    fn attach_parts_refuse_before_touching_any_session() {
        let (_dir, runtime) = runtime("rt-attach-parts");
        runtime
            .create_machine(&NewMachineSpec::named(
                "proc",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        runtime
            .create_machine(&NewMachineSpec::named(
                "vm",
                MachineBackend::Microvm,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let pty = PtySpec { cols: 80, rows: 24 };
        let timeout = Duration::from_secs(30);
        assert!(runtime
            .microvm_attach_parts("ghost", "/bin/sh", pty, timeout)
            .is_err());
        let err = runtime
            .microvm_attach_parts("proc", "/bin/sh", pty, timeout)
            .unwrap_err();
        assert!(err.contains("needs a microvm"), "{err}");
        let err = runtime
            .microvm_attach_parts("vm", "/bin/sh", pty, timeout)
            .unwrap_err();
        assert!(err.contains("need running"), "{err}");
        runtime
            .store()
            .update_state("vm", MachineState::Running)
            .unwrap();
        let err = runtime
            .microvm_attach_parts("vm", "/bin/sh", PtySpec { cols: 0, rows: 24 }, timeout)
            .unwrap_err();
        assert!(err.contains("out of range"), "{err}");
        assert!(runtime
            .microvm_attach_parts("vm", "  ", pty, timeout)
            .is_err());
        let err = runtime
            .microvm_attach_parts("vm", "/bin/sh", pty, timeout)
            .unwrap_err();
        assert!(err.contains("offline"), "{err}");
        // Online supervisor: parts resolve with a streaming PTY
        // request carrying the shell.
        let run = runtime.slot_path("vm").join(MACHINE_RUN_SUBDIR);
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join(MACHINE_VSOCK_UDS), b"").unwrap();
        let (uds, request) = runtime
            .microvm_attach_parts("vm", "/bin/sh", pty, timeout)
            .unwrap();
        assert_eq!(uds, run.join(MACHINE_VSOCK_UDS));
        assert_eq!(request.argv, vec!["/bin/sh".to_string()]);
        assert_eq!(request.pty, Some(pty));
        assert_eq!(request.stream_stdin, Some(true));
    }

    #[test]
    fn port_parts_gate_backend_state_and_supervisor() {
        let (_dir, runtime) = runtime("rt-port-parts");
        runtime
            .create_machine(&NewMachineSpec::named(
                "proc",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        runtime
            .create_machine(&NewMachineSpec::named(
                "vm",
                MachineBackend::Microvm,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        assert!(runtime.microvm_port_parts("ghost").is_err());
        let err = runtime.microvm_port_parts("proc").unwrap_err();
        assert!(err.contains("needs a microvm"), "{err}");
        let err = runtime.microvm_port_parts("vm").unwrap_err();
        assert!(err.contains("need running"), "{err}");
        runtime
            .store()
            .update_state("vm", MachineState::Running)
            .unwrap();
        let err = runtime.microvm_port_parts("vm").unwrap_err();
        assert!(err.contains("offline"), "{err}");
        let run = runtime.slot_path("vm").join(MACHINE_RUN_SUBDIR);
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join(MACHINE_VSOCK_UDS), b"").unwrap();
        assert_eq!(
            runtime.microvm_port_parts("vm").unwrap(),
            run.join(MACHINE_VSOCK_UDS)
        );
    }

    #[test]
    fn mux_attach_parts_validate_and_resolve() {
        let (_dir, runtime) = runtime("rt-mux-attach-parts");
        runtime
            .create_machine(&NewMachineSpec::named(
                "proc",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        runtime
            .create_machine(&NewMachineSpec::named(
                "vm",
                MachineBackend::Microvm,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        assert!(runtime
            .microvm_mux_attach_parts("ghost", "cli", 80, 24, None, false)
            .is_err());
        let err = runtime
            .microvm_mux_attach_parts("proc", "cli", 80, 24, None, false)
            .unwrap_err();
        assert!(err.contains("needs a microvm"), "{err}");
        let err = runtime
            .microvm_mux_attach_parts("vm", "cli", 80, 24, None, false)
            .unwrap_err();
        assert!(err.contains("need running"), "{err}");
        runtime
            .store()
            .update_state("vm", MachineState::Running)
            .unwrap();
        assert!(runtime
            .microvm_mux_attach_parts("vm", "", 80, 24, None, false)
            .is_err());
        assert!(runtime
            .microvm_mux_attach_parts("vm", &"c".repeat(129), 80, 24, None, false)
            .is_err());
        let err = runtime
            .microvm_mux_attach_parts("vm", "cli", 0, 24, None, false)
            .unwrap_err();
        assert!(err.contains("out of range"), "{err}");
        let err = runtime
            .microvm_mux_attach_parts("vm", "cli", 80, 24, None, false)
            .unwrap_err();
        assert!(err.contains("offline"), "{err}");
        // Online supervisor: parts resolve with a fresh-cursor hello.
        let run = runtime.slot_path("vm").join(MACHINE_RUN_SUBDIR);
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join(MACHINE_VSOCK_UDS), b"").unwrap();
        let (uds, hello) = runtime
            .microvm_mux_attach_parts("vm", "cli", 100, 30, Some(7), true)
            .unwrap();
        assert_eq!(uds, run.join(MACHINE_VSOCK_UDS));
        assert_eq!(hello.client_id, "cli");
        assert!(hello.read_only);
        assert_eq!((hello.cols, hello.rows), (100, 30));
        assert_eq!(hello.pane, Some(7));
        assert_eq!((hello.last_gen, hello.last_seq), (0, 0));
    }

    #[test]
    fn attach_survival_mode_channels() {
        assert!(AttachSurvivalMode::ExitOnSleep.power_channel().is_none());
        // Resilient subscribes where the platform supports it and
        // declines cleanly elsewhere (never panics either way).
        let _channel = AttachSurvivalMode::Resilient.power_channel();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn termios_guard_raw_verifies_and_resets_on_drop() {
        use std::io::Read;
        use std::os::fd::FromRawFd;
        let (mut master, mut slave) = (0, 0);
        assert_eq!(
            unsafe {
                // `termp`/`winp` mutability differs by OS (macOS takes
                // `*mut`); `null_mut` satisfies both spellings.
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let mut before: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(slave, &mut before) }, 0);
        {
            let guard = PtyTermiosGuard::new(slave).unwrap();
            guard.make_raw().unwrap();
            // Raw actually landed (verified, not assumed).
            let mut raw: libc::termios = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::tcgetattr(slave, &mut raw) }, 0);
            assert_eq!(raw.c_lflag & (libc::ISIG | libc::ICANON | libc::ECHO), 0);
        }
        // Drop restores the saved mode and emits the orphan reset.
        let mut after: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(slave, &mut after) }, 0);
        assert_eq!(after.c_iflag, before.c_iflag);
        assert_eq!(after.c_oflag, before.c_oflag);
        assert_eq!(after.c_cflag, before.c_cflag);
        assert_eq!(after.c_lflag, before.c_lflag);
        assert_eq!(ORPHAN_MODE_RESET, b"\x1b[0m\x1b[?25h\x1b[?1049l".as_slice());
        let mut master_file = unsafe { std::fs::File::from_raw_fd(master) };
        let mut reset = vec![0u8; ORPHAN_MODE_RESET.len()];
        master_file.read_exact(&mut reset).unwrap();
        assert_eq!(reset, ORPHAN_MODE_RESET);
        unsafe { libc::close(slave) };
    }

    #[cfg(unix)]
    #[test]
    fn termios_guard_rejects_bad_fd() {
        assert!(PtyTermiosGuard::new(-1).is_err());
        let null = std::fs::File::open("/dev/null").unwrap();
        use std::os::unix::io::AsRawFd;
        assert!(PtyTermiosGuard::new(null.as_raw_fd()).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_process_confines_cwd_and_merges_env() {
        let (_dir, runtime) = runtime("rt-exec-proc");
        let mut spec = NewMachineSpec::named(
            "proc",
            MachineBackend::Process,
            WorkloadProfile::AgentWorkspace,
        );
        spec.env.insert("KEEP".to_string(), "record".to_string());
        spec.env.insert("SHARED".to_string(), "record".to_string());
        runtime.create_machine(&spec).unwrap();
        let workspace = runtime.slot_path("proc").join("workspace");
        std::fs::create_dir_all(workspace.join("sub")).unwrap();
        let out = runtime
            .exec_in_machine(
                "proc",
                &MachineExecOptions {
                    argv: vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        "pwd; echo $KEEP-$SHARED-$ADD".to_string(),
                    ],
                    cwd: Some("sub".to_string()),
                    env: vec![
                        ("SHARED".to_string(), "caller".to_string()),
                        ("ADD".to_string(), "new".to_string()),
                    ],
                    timeout: Duration::from_secs(10),
                    pty: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(out.code, 0);
        assert!(!out.timed_out);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("workspace/sub"), "{text}");
        assert!(text.contains("record-caller-new"), "{text}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_process_timeout_reports_timed_out() {
        let (_dir, runtime) = runtime("rt-exec-timeout");
        runtime
            .create_machine(&NewMachineSpec::named(
                "proc",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let out = runtime
            .exec_in_machine(
                "proc",
                &MachineExecOptions {
                    argv: vec!["/bin/sleep".to_string(), "30".to_string()],
                    timeout: Duration::from_secs(1),
                    ..exec_opts(Vec::new())
                },
            )
            .await
            .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.code, 124);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_process_injects_workspace_env_by_default() {
        let (_dir, runtime) = runtime("rt-exec-env");
        runtime
            .create_machine(&NewMachineSpec::named(
                "proc",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let workspace = runtime.slot_path("proc").join("workspace");
        let expected = workspace.canonicalize().unwrap();
        // Empty caller env: both records land with computed values.
        let out = runtime
            .exec_in_machine(
                "proc",
                &MachineExecOptions {
                    argv: vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        "echo $RUNNER_MACHINE_WORKSPACE; echo $RUNNER_MACHINE_CWD".to_string(),
                    ],
                    ..exec_opts(Vec::new())
                },
            )
            .await
            .unwrap();
        assert_eq!(out.code, 0);
        let text = String::from_utf8(out.stdout).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next().unwrap(), expected.display().to_string());
        assert_eq!(lines.next().unwrap(), expected.display().to_string());
        // Explicit caller override wins over the default.
        let out = runtime
            .exec_in_machine(
                "proc",
                &MachineExecOptions {
                    argv: vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        "echo $RUNNER_MACHINE_CWD".to_string(),
                    ],
                    env: vec![(
                        "RUNNER_MACHINE_CWD".to_string(),
                        "/tmp/caller-wins".to_string(),
                    )],
                    ..exec_opts(Vec::new())
                },
            )
            .await
            .unwrap();
        assert_eq!(out.code, 0);
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text.trim(), "/tmp/caller-wins");
    }

    // Session exec against a connected stream: every refusal fires
    // before the session is touched (the fake guest never sees a
    // request line).
    #[cfg(unix)]
    #[tokio::test]
    async fn microvm_session_exec_refusals_without_touching_session() {
        let (dir, runtime) = runtime("rt-session-refuse");
        runtime
            .create_machine(&NewMachineSpec::named(
                "proc",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        runtime
            .create_machine(&NewMachineSpec::named(
                "vm",
                MachineBackend::Microvm,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let uds = dir.path().join("v.sock");
        let listen_path = crate::vsock::guest_listen_path(&uds);
        let dialed = tokio::spawn({
            let uds = uds.clone();
            async move { crate::vsock::VsockSession::connect(&uds, Duration::from_secs(10)).await }
        });
        let guest = connect_unix_retry_async(&listen_path).await;
        let mut session = dialed.await.unwrap().unwrap();

        // Unknown machine, empty argv, wrong backend, unrunning
        // slot, host-relative cwd, bad pty: all fail closed.
        let err = runtime
            .exec_in_microvm_session(&mut session, "ghost", &exec_opts(vec!["true"]))
            .await
            .unwrap_err();
        assert!(err.contains("ghost"), "{err}");
        let err = runtime
            .exec_in_microvm_session(&mut session, "vm", &exec_opts(Vec::new()))
            .await
            .unwrap_err();
        assert!(err.contains("needs a command"), "{err}");
        let err = runtime
            .exec_in_microvm_session(&mut session, "proc", &exec_opts(vec!["true"]))
            .await
            .unwrap_err();
        assert!(err.contains("needs a microvm"), "{err}");
        let err = runtime
            .exec_in_microvm_session(&mut session, "vm", &exec_opts(vec!["true"]))
            .await
            .unwrap_err();
        assert!(err.contains("need running"), "{err}");
        runtime
            .store()
            .update_state("vm", MachineState::Running)
            .unwrap();
        let err = runtime
            .exec_in_microvm_session(
                &mut session,
                "vm",
                &MachineExecOptions {
                    cwd: Some("sub".to_string()),
                    ..exec_opts(vec!["true"])
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("host-relative cwd"), "{err}");
        let err = runtime
            .exec_in_microvm_session(
                &mut session,
                "vm",
                &MachineExecOptions {
                    pty: Some(PtySpec { cols: 0, rows: 24 }),
                    ..exec_opts(vec!["true"])
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("out of range"), "{err}");
        session.close().await.unwrap();
        drop(guest);
    }

    // Session exec success path: one command over the kept-alive
    // stream streams chunks and the exit code.
    #[cfg(unix)]
    #[tokio::test]
    async fn microvm_session_exec_serves_fake_guest() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let (dir, runtime) = runtime("rt-session-ok");
        let mut spec = NewMachineSpec::named(
            "vm",
            MachineBackend::Microvm,
            WorkloadProfile::AgentWorkspace,
        );
        spec.env.insert("KEEP".to_string(), "record".to_string());
        runtime.create_machine(&spec).unwrap();
        runtime
            .store()
            .update_state("vm", MachineState::Running)
            .unwrap();
        let uds = dir.path().join("v.sock");
        let listen_path = crate::vsock::guest_listen_path(&uds);
        let dialed = tokio::spawn({
            let uds = uds.clone();
            async move { crate::vsock::VsockSession::connect(&uds, Duration::from_secs(10)).await }
        });
        let guest = connect_unix_retry_async(&listen_path).await;
        let (guest_reader, mut guest_writer) = guest.into_split();
        let mut guest_lines = tokio::io::BufReader::new(guest_reader).lines();
        let mut session = dialed.await.unwrap().unwrap();
        let guest_task = tokio::spawn(async move {
            use base64::Engine;
            let line = guest_lines.next_line().await.unwrap().unwrap();
            let request: runner_guest_agent::ExecRequest =
                serde_json::from_str(line.trim()).unwrap();
            let chunk = runner_guest_agent::ExecChunk {
                stream: runner_guest_agent::STREAM_STDOUT,
                data_b64: base64::engine::general_purpose::STANDARD.encode(b"guest-out"),
            };
            guest_writer
                .write_all(runner_guest_agent::encode_line(&chunk).unwrap().as_bytes())
                .await
                .unwrap();
            let result = runner_guest_agent::ExecResult { exit_code: 7 };
            guest_writer
                .write_all(runner_guest_agent::encode_line(&result).unwrap().as_bytes())
                .await
                .unwrap();
            request
        });
        let out = runtime
            .exec_in_microvm_session(&mut session, "vm", &exec_opts(vec!["id"]))
            .await
            .unwrap();
        assert_eq!(out.code, 7);
        assert!(!out.timed_out);
        assert_eq!(out.stdout, b"guest-out");
        assert!(out.stderr.is_empty());
        let request = guest_task.await.unwrap();
        assert_eq!(request.argv, vec!["id".to_string()]);
        assert!(request
            .env
            .contains(&("KEEP".to_string(), "record".to_string())));
        session.close().await.unwrap();
    }

    #[tokio::test]
    async fn exec_refuses_offline_machines_fail_closed() {
        let (_dir, runtime) = runtime("rt-exec-refuse");
        for (name, backend) in [
            ("ctr", MachineBackend::Container),
            ("vm", MachineBackend::Microvm),
        ] {
            runtime
                .create_machine(&NewMachineSpec::named(
                    name,
                    backend,
                    WorkloadProfile::AgentWorkspace,
                ))
                .unwrap();
            // Created (never running): refused before any runtime
            // probe or socket touch.
            let err = runtime
                .exec_in_machine(name, &exec_opts(vec!["true"]))
                .await
                .unwrap_err();
            assert!(err.contains("need running"), "{err}");
        }
        // Running microvm without a supervisor socket: actionable
        // offline error, never a faked success.
        runtime
            .store()
            .update_state("vm", MachineState::Running)
            .unwrap();
        let err = runtime
            .exec_in_machine("vm", &exec_opts(vec!["true"]))
            .await
            .unwrap_err();
        assert!(err.contains("offline"), "{err}");
        // Host-relative cwd has no guest mapping: refused.
        let err = runtime
            .exec_in_machine(
                "vm",
                &MachineExecOptions {
                    cwd: Some("sub".to_string()),
                    ..exec_opts(vec!["true"])
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("host-relative cwd"), "{err}");
        // Request validation runs before the backend dispatch.
        runtime
            .create_machine(&NewMachineSpec::named(
                "proc",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let err = runtime
            .exec_in_machine(
                "proc",
                &MachineExecOptions {
                    timeout: Duration::from_secs(0),
                    ..exec_opts(vec!["true"])
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("timeout_secs"), "{err}");
        let err = runtime
            .exec_in_machine("proc", &exec_opts(Vec::new()))
            .await
            .unwrap_err();
        assert!(err.contains("empty argv"), "{err}");
        // The process tier cannot back a PTY with captured pipes.
        let err = runtime
            .exec_in_machine(
                "proc",
                &MachineExecOptions {
                    pty: Some(PtySpec { cols: 80, rows: 24 }),
                    ..exec_opts(vec!["true"])
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("pty"), "{err}");
    }

    #[tokio::test]
    async fn control_metadata_only_without_runtime() {
        use runner_core::fs::machine::MachineControlAction;
        let (_dir, runtime) = runtime("rt-ctl-meta");
        runtime
            .create_machine(&NewMachineSpec::named(
                "ctr",
                MachineBackend::Container,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        // No discoverable runtime (unit-test env): metadata-only
        // transitions, never a spawn.
        let no_runtime = || Err::<PathBuf, String>("no runtime".to_string());
        let record = runtime
            .control_persistent_machine_with_probe("ctr", MachineControlAction::Start, &no_runtime)
            .await
            .unwrap();
        assert_eq!(record.state, MachineState::Running);
        let record = runtime
            .control_persistent_machine_with_probe("ctr", MachineControlAction::Stop, &no_runtime)
            .await
            .unwrap();
        assert_eq!(record.state, MachineState::Stopped);
        // Illegal transitions still fail closed on the metadata path.
        let err = runtime
            .control_persistent_machine_with_probe("ctr", MachineControlAction::Pause, &no_runtime)
            .await
            .unwrap_err();
        assert!(err.contains("cannot pause"), "{err}");
        // Process control is always metadata-only.
        runtime
            .create_machine(&NewMachineSpec::named(
                "proc",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let record = runtime
            .control_persistent_machine("proc", MachineControlAction::Start)
            .await
            .unwrap();
        assert_eq!(record.state, MachineState::Running);
        // Remove deletes the slot.
        runtime
            .control_persistent_machine("proc", MachineControlAction::Remove)
            .await
            .unwrap();
        assert!(runtime.store().load_machine("proc").is_err());
    }

    // A live fake runtime receives the pause call; a failing one
    // propagates with no state change.
    #[cfg(unix)]
    #[tokio::test]
    async fn control_container_bridges_live_runtime() {
        use runner_core::fs::machine::MachineControlAction;
        let dir = runner_core::test_support::TempDir::new("rt-ctl-live").unwrap();
        let shim = dir.path().join("runc");
        let calls_path = dir.path().join("calls");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n",
                calls_path.display()
            ),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let config = SandboxMachinesConfig {
            dir: Some(dir.path().join("machines")),
            ..SandboxMachinesConfig::default()
        };
        let runtime = MachineRuntime::open(&config).unwrap();
        runtime
            .create_machine(&NewMachineSpec::named(
                "ctr",
                MachineBackend::Container,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        runtime
            .store()
            .update_state("ctr", MachineState::Running)
            .unwrap();
        let probe = || Ok::<PathBuf, String>(shim.clone());
        let record = runtime
            .control_persistent_machine_with_probe("ctr", MachineControlAction::Pause, &probe)
            .await
            .unwrap();
        assert_eq!(record.state, MachineState::Paused);
        let calls = std::fs::read_to_string(dir.path().join("calls")).unwrap();
        assert!(calls.contains("pause runner-mach-ctr"), "{calls}");
        // Failing runtime: error propagates, state untouched.
        std::fs::write(&shim, "#!/bin/sh\nexit 1\n").unwrap();
        let err = runtime
            .control_persistent_machine_with_probe("ctr", MachineControlAction::Resume, &probe)
            .await
            .unwrap_err();
        assert!(err.contains("resume"), "{err}");
        assert_eq!(
            runtime.store().load_machine("ctr").unwrap().state,
            MachineState::Paused
        );
    }

    // Container Start with a discovered runtime but no slot rootfs
    // stays metadata-only (no OCI fixtures on disk).
    #[tokio::test]
    async fn control_start_without_rootfs_stays_metadata_only() {
        use runner_core::fs::machine::MachineControlAction;
        let (_dir, runtime) = runtime("rt-start-norootfs");
        runtime
            .create_machine(&NewMachineSpec::named(
                "ctr",
                MachineBackend::Container,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let probe = || Ok::<PathBuf, String>(PathBuf::from("runc"));
        let record = runtime
            .control_persistent_machine_with_probe("ctr", MachineControlAction::Start, &probe)
            .await
            .unwrap();
        assert_eq!(record.state, MachineState::Running);
        // No bundle was staged: the starter never ran.
        assert!(!runtime.slot_path("ctr").join("bundle").exists());
    }

    // Container Start with runtime + rootfs boots through the
    // starter: success transitions, failure propagates with state
    // untouched and the slot bundle left for inspection.
    #[cfg(unix)]
    #[tokio::test]
    async fn control_start_boots_persistent_container() {
        use runner_core::fs::machine::MachineControlAction;
        let dir = runner_core::test_support::TempDir::new("rt-start-live").unwrap();
        let shim = dir.path().join("runc");
        let calls_path = dir.path().join("calls");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n",
                calls_path.display()
            ),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let config = SandboxMachinesConfig {
            dir: Some(dir.path().join("machines")),
            ..SandboxMachinesConfig::default()
        };
        let runtime = MachineRuntime::open(&config).unwrap();
        runtime
            .create_machine(&NewMachineSpec::named(
                "ctr",
                MachineBackend::Container,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        std::fs::create_dir_all(runtime.slot_path("ctr").join("rootfs")).unwrap();
        let probe = || Ok::<PathBuf, String>(shim.clone());
        let record = runtime
            .control_persistent_machine_with_probe("ctr", MachineControlAction::Start, &probe)
            .await
            .unwrap();
        assert_eq!(record.state, MachineState::Running);
        assert!(runtime
            .slot_path("ctr")
            .join("bundle")
            .join("config.json")
            .is_file());
        let calls = std::fs::read_to_string(dir.path().join("calls")).unwrap();
        assert!(calls.contains("run --detach"), "{calls}");
        assert!(calls.contains("runner-mach-ctr"), "{calls}");
        // Failing starter: error propagates, state untouched.
        std::fs::write(&shim, "#!/bin/sh\necho boom >&2\nexit 1\n").unwrap();
        runtime
            .create_machine(&NewMachineSpec::named(
                "ctr2",
                MachineBackend::Container,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        std::fs::create_dir_all(runtime.slot_path("ctr2").join("rootfs")).unwrap();
        let err = runtime
            .control_persistent_machine_with_probe("ctr2", MachineControlAction::Start, &probe)
            .await
            .unwrap_err();
        assert!(err.contains("start failed"), "{err}");
        assert_eq!(
            runtime.store().load_machine("ctr2").unwrap().state,
            MachineState::Created
        );
    }

    #[test]
    fn start_spec_helpers_map_record_fields() {
        let (_dir, runtime) = runtime("rt-start-spec");
        let mut spec = NewMachineSpec::named(
            "ctr",
            MachineBackend::Container,
            WorkloadProfile::AgentWorkspace,
        );
        spec.gpu_count = 3;
        spec.vcpu_count = 4;
        spec.mem_size_mib = 8192;
        spec.services_enabled = true;
        runtime.create_machine(&spec).unwrap();
        let record = runtime.store().load_machine("ctr").unwrap();
        assert_eq!(container_start_limits(&record), (400, 8192 * 1024 * 1024));
        assert_eq!(
            container_start_gpus(&record),
            vec!["0".to_string(), "1".to_string(), "2".to_string()]
        );
        // Zero resources clamp into the accepted ranges.
        let mut bare = record.clone();
        bare.vcpu_count = 0;
        bare.mem_size_mib = 0;
        bare.gpu_count = 0;
        assert_eq!(container_start_limits(&bare), (1, 1));
        assert!(container_start_gpus(&bare).is_empty());
        // Rootfs gate + spec shape.
        let slot = runtime.slot_path("ctr");
        assert!(slot_rootfs_dir(&slot).is_none());
        std::fs::create_dir_all(slot.join("rootfs")).unwrap();
        let rootfs = slot_rootfs_dir(&slot).unwrap();
        let built = runtime.persistent_start_spec(&record, &rootfs).unwrap();
        assert_eq!(
            built.entrypoint,
            vec!["sleep".to_string(), "infinity".to_string()]
        );
        // Cgroup caps ride the job env (additive, after record keys).
        assert!(built
            .env
            .iter()
            .any(|entry| entry == &format!("MEMORY_LIMIT={}", 8192u64 * 1024 * 1024)));
        assert!(built.env.iter().any(|entry| entry == "CPU_WEIGHT=400"));
        // An explicit MEMORY_LIMIT override wins single-entry: no
        // duplicate MEMORY_LIMIT= lines in the bundle env.
        let mut override_spec = NewMachineSpec::named(
            "ctr-override",
            MachineBackend::Container,
            WorkloadProfile::AgentWorkspace,
        );
        override_spec.vcpu_count = 4;
        override_spec.mem_size_mib = 8192;
        override_spec
            .env
            .insert("MEMORY_LIMIT".to_string(), "overridden".to_string());
        runtime.create_machine(&override_spec).unwrap();
        let override_record = runtime.store().load_machine("ctr-override").unwrap();
        let override_slot = runtime.slot_path("ctr-override");
        std::fs::create_dir_all(override_slot.join("rootfs")).unwrap();
        let override_rootfs = slot_rootfs_dir(&override_slot).unwrap();
        let override_built = runtime
            .persistent_start_spec(&override_record, &override_rootfs)
            .unwrap();
        let memory_limits: Vec<&String> = override_built
            .env
            .iter()
            .filter(|entry| entry.starts_with("MEMORY_LIMIT="))
            .collect();
        assert_eq!(memory_limits, vec!["MEMORY_LIMIT=overridden"]);
        assert_eq!(built.rootfs_dir, rootfs);
        assert!(built.workspace_host.ends_with("workspace"));
        assert_eq!(built.limits, Some((400, 8192 * 1024 * 1024)));
        assert_eq!(
            built.gpus,
            vec!["0".to_string(), "1".to_string(), "2".to_string()]
        );
        // Record wants services but the operator config forbids them.
        assert!(!built.services_enabled);
        // Userns-root without subordinate ids fails closed.
        let mut userns_spec = NewMachineSpec::named(
            "ctruser",
            MachineBackend::Container,
            WorkloadProfile::AgentWorkspace,
        );
        userns_spec.root_access = RootMode::UserNsRoot;
        runtime.create_machine(&userns_spec).unwrap();
        let userns_record = runtime.store().load_machine("ctruser").unwrap();
        let err = runtime
            .persistent_start_spec(&userns_record, &rootfs)
            .unwrap_err();
        assert!(err.contains("allow_userns_subids"), "{err}");
    }

    #[test]
    fn host_winsize_pty_spec_stays_in_range() {
        let spec = host_winsize_pty_spec();
        assert!((1..=512).contains(&spec.cols));
        assert!((1..=512).contains(&spec.rows));
    }
}

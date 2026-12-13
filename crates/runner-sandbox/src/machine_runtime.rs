//! Unified machine lifecycle and fork orchestration (Candidate U
//! Phase 1).
//!
//! [`MachineRuntime`] drives [`MachineStore`] slots across backends:
//! MicroVM (live UDS snapshot fork), Container (CoW rootfs/workspace
//! bundle fork), and portable Process (CoW workspace fork). Fork
//! staging dirs are rolled back on any failure; only
//! [`MachineStore::commit_fork`] publishes a slot.

use std::path::{Path, PathBuf};

use runner_core::config::SandboxMachinesConfig;
use runner_core::fs::cow::cow_clone_tree;
use runner_core::fs::machine::{
    resolve_machine_dir, MachineBackend, MachineRecord, MachineState, MachineStore, NewMachineSpec,
    MACHINE_BUNDLE_SUBDIR, MACHINE_WORKSPACE_SUBDIR,
};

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
    use std::collections::HashMap;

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
        FirecrackerClient::new(socket)
            .live_fork_snapshot(staging, rootfs_opt)
            .await?;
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
        let mut supervisor = MicroVmSupervisor::new(config).with_persistent_run_dir(slot.clone());
        supervisor
            .launch_restored(firecracker_bin, &snapshot, &mem, &vsock_uds)
            .await?;
        self.store.update_state(fork_name, MachineState::Running)?;
        Ok(ForkBoot {
            supervisor,
            entropy_seed_b64: fresh_entropy_seed_b64(),
            instance_hostname: fork_name.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runner_core::fs::machine::WorkloadProfile;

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
}

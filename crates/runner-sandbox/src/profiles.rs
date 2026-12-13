//! Workload profile resolution for machine sandboxes (Candidate U
//! Phase 2).
//!
//! [`resolve_profile`] turns a [`WorkloadProfile`] + backend +
//! operator config into a [`WorkloadProfileSpec`]: root mode, GPU
//! requirements, `/dev/shm` sizing, readiness probes, service
//! units, and profile mounts. GPU profiles demand real devices;
//! [`WorkloadProfile::NestedDocker`] demands the service
//! supervisor plus an isolated guest `dockerd`, and never touches
//! the host Docker socket.

use runner_core::config::SandboxMachinesConfig;
use runner_core::fs::machine::{MachineBackend, RootMode, ServiceUnitSpec, WorkloadProfile};

/// Default `/dev/shm` sizes in MiB.
pub const SHM_MB_AGENT: u64 = 64;
pub const SHM_MB_CUDA_DEV: u64 = 1024;
pub const SHM_MB_INFERENCE: u64 = 2048;
pub const SHM_MB_MEDIA: u64 = 512;
pub const SHM_MB_NESTED_DOCKER: u64 = 64;

/// Default inference-server readiness probe target.
pub const DEFAULT_INFERENCE_PROBE: &str = "http://127.0.0.1:8000/health";
/// Guest-internal Docker data root (never the host socket tree).
pub const GUEST_DOCKER_DATA_ROOT: &str = "/var/lib/docker";

/// One profile-declared mount (tmpfs scratch today; the type can
/// also express bind sources, which is why the NestedDocker
/// no-`docker.sock` invariant is asserted, not assumed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileMount {
    pub destination: String,
    pub mount_type: String,
    pub source: String,
    pub options: Vec<String>,
}

fn shm_mount(size_mb: u64) -> ProfileMount {
    ProfileMount {
        destination: "/dev/shm".to_string(),
        mount_type: "tmpfs".to_string(),
        source: "shm".to_string(),
        options: vec![
            "rw".to_string(),
            "nosuid".to_string(),
            "nodev".to_string(),
            format!("size={size_mb}M"),
        ],
    }
}

/// Resolved workload profile: every knob a launcher needs.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkloadProfileSpec {
    pub profile: WorkloadProfile,
    pub backend: MachineBackend,
    pub root: RootMode,
    pub gpu_count: u32,
    pub gpu_sku: Option<String>,
    /// Attach audited CDI GPU `createContainer` hooks at launch.
    pub cdi_hooks: bool,
    pub shm_size_mb: u64,
    pub readiness_probe: Option<String>,
    pub services: Vec<ServiceUnitSpec>,
    pub mounts: Vec<ProfileMount>,
}

/// Isolated guest `dockerd`: data lives under the guest root, the
/// daemon listens on the guest-internal socket only, and no host
/// path (especially `/var/run/docker.sock`) is ever referenced.
fn isolated_dockerd_unit() -> ServiceUnitSpec {
    ServiceUnitSpec {
        name: "dockerd".to_string(),
        argv: vec![
            "dockerd".to_string(),
            "--data-root".to_string(),
            GUEST_DOCKER_DATA_ROOT.to_string(),
            "--host".to_string(),
            "unix:///var/run/docker.sock".to_string(),
            "--iptables=false".to_string(),
            "--bridge=none".to_string(),
        ],
        cwd: "/".to_string(),
        restart_on_exit: true,
        readiness_target: Some("unix:///var/run/docker.sock".to_string()),
    }
}

/// Resolve `profile` for `backend` under the operator's
/// `[sandbox.machines]` config. GPU profiles require at least one
/// device; NestedDocker requires the Docker + services allowlist,
/// refuses the Process tier, and pins an isolated guest daemon.
pub fn resolve_profile(
    profile: WorkloadProfile,
    backend: MachineBackend,
    machines: &SandboxMachinesConfig,
    gpu_count: u32,
    gpu_sku: Option<&str>,
) -> Result<WorkloadProfileSpec, String> {
    let shm_size_mb = match profile {
        WorkloadProfile::AgentWorkspace => SHM_MB_AGENT,
        WorkloadProfile::CudaDev => SHM_MB_CUDA_DEV,
        WorkloadProfile::LlmInference => SHM_MB_INFERENCE,
        WorkloadProfile::MediaPipeline => SHM_MB_MEDIA,
        WorkloadProfile::NestedDocker => SHM_MB_NESTED_DOCKER,
    };
    let mut spec = WorkloadProfileSpec {
        profile,
        backend,
        root: RootMode::Unprivileged,
        gpu_count,
        gpu_sku: gpu_sku.map(str::to_string),
        cdi_hooks: false,
        shm_size_mb,
        readiness_probe: None,
        services: Vec::new(),
        mounts: vec![shm_mount(shm_size_mb)],
    };
    match profile {
        WorkloadProfile::AgentWorkspace | WorkloadProfile::MediaPipeline => Ok(spec),
        WorkloadProfile::CudaDev | WorkloadProfile::LlmInference => {
            if gpu_count < 1 {
                return Err(format!("{profile:?} profile requires gpu_count >= 1"));
            }
            spec.cdi_hooks = true;
            if profile == WorkloadProfile::LlmInference {
                spec.readiness_probe = Some(DEFAULT_INFERENCE_PROBE.to_string());
            }
            Ok(spec)
        }
        WorkloadProfile::NestedDocker => {
            if !(machines.allow_nested_docker && machines.allow_services) {
                return Err(
                    "nested-docker profile requires allow_nested_docker and allow_services"
                        .to_string(),
                );
            }
            match backend {
                MachineBackend::Process => {
                    return Err("nested-docker profile cannot run on the process tier".to_string());
                }
                MachineBackend::Microvm => {
                    spec.root = RootMode::GuestRoot;
                }
                MachineBackend::Container => {
                    if !machines.allow_userns_subids {
                        return Err(
                            "nested-docker containers require validated allow_userns_subids"
                                .to_string(),
                        );
                    }
                    machines.validate()?;
                    spec.root = RootMode::UserNsRoot;
                }
            }
            spec.services = vec![isolated_dockerd_unit()];
            Ok(spec)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machines() -> SandboxMachinesConfig {
        SandboxMachinesConfig::default()
    }

    fn docker_machines() -> SandboxMachinesConfig {
        SandboxMachinesConfig {
            allow_services: true,
            allow_nested_docker: true,
            allow_userns_subids: true,
            subuid_start: Some(100000),
            subgid_start: Some(200000),
            ..SandboxMachinesConfig::default()
        }
    }

    #[test]
    fn plain_profiles_resolve_everywhere_unprivileged() {
        for profile in [
            WorkloadProfile::AgentWorkspace,
            WorkloadProfile::MediaPipeline,
        ] {
            for backend in [
                MachineBackend::Microvm,
                MachineBackend::Container,
                MachineBackend::Process,
            ] {
                let spec = resolve_profile(profile, backend, &machines(), 0, None).unwrap();
                assert_eq!(spec.root, RootMode::Unprivileged);
                assert!(!spec.cdi_hooks);
                assert!(spec.services.is_empty());
            }
        }
    }

    #[test]
    fn gpu_profiles_require_a_device_and_enable_cdi_and_shm() {
        for profile in [WorkloadProfile::CudaDev, WorkloadProfile::LlmInference] {
            let err = resolve_profile(profile, MachineBackend::Microvm, &machines(), 0, None)
                .unwrap_err();
            assert!(err.contains("gpu_count"), "{err}");
            let spec = resolve_profile(
                profile,
                MachineBackend::Microvm,
                &machines(),
                2,
                Some("sm_90"),
            )
            .unwrap();
            assert!(spec.cdi_hooks);
            assert_eq!(spec.gpu_count, 2);
            assert_eq!(spec.gpu_sku.as_deref(), Some("sm_90"));
            let shm = spec
                .mounts
                .iter()
                .find(|mount| mount.destination == "/dev/shm")
                .expect("shm mount");
            assert!(
                shm.options.iter().any(|o| o.starts_with("size=")),
                "{shm:?}"
            );
        }
        let cuda = resolve_profile(
            WorkloadProfile::CudaDev,
            MachineBackend::Container,
            &machines(),
            1,
            None,
        )
        .unwrap();
        assert_eq!(cuda.readiness_probe, None);
        let inference = resolve_profile(
            WorkloadProfile::LlmInference,
            MachineBackend::Container,
            &machines(),
            1,
            None,
        )
        .unwrap();
        assert_eq!(
            inference.readiness_probe.as_deref(),
            Some(DEFAULT_INFERENCE_PROBE)
        );
    }

    #[test]
    fn nested_docker_enforces_allowlist_tier_and_root() {
        // Allowlist off.
        assert!(resolve_profile(
            WorkloadProfile::NestedDocker,
            MachineBackend::Microvm,
            &machines(),
            0,
            None
        )
        .is_err());
        let mut half = machines();
        half.allow_nested_docker = true;
        assert!(resolve_profile(
            WorkloadProfile::NestedDocker,
            MachineBackend::Microvm,
            &half,
            0,
            None
        )
        .is_err());
        // Process tier always refuses.
        assert!(resolve_profile(
            WorkloadProfile::NestedDocker,
            MachineBackend::Process,
            &docker_machines(),
            0,
            None
        )
        .is_err());
        // MicroVM pins guest root.
        let spec = resolve_profile(
            WorkloadProfile::NestedDocker,
            MachineBackend::Microvm,
            &docker_machines(),
            0,
            None,
        )
        .unwrap();
        assert_eq!(spec.root, RootMode::GuestRoot);
        // Containers need validated subordinate ids.
        let mut no_subids = docker_machines();
        no_subids.allow_userns_subids = false;
        assert!(resolve_profile(
            WorkloadProfile::NestedDocker,
            MachineBackend::Container,
            &no_subids,
            0,
            None
        )
        .is_err());
        let mut bad_subids = docker_machines();
        bad_subids.subuid_start = Some(0);
        assert!(resolve_profile(
            WorkloadProfile::NestedDocker,
            MachineBackend::Container,
            &bad_subids,
            0,
            None
        )
        .is_err());
        let spec = resolve_profile(
            WorkloadProfile::NestedDocker,
            MachineBackend::Container,
            &docker_machines(),
            0,
            None,
        )
        .unwrap();
        assert_eq!(spec.root, RootMode::UserNsRoot);
    }

    #[test]
    fn no_profile_ever_references_the_host_docker_socket() {
        let profiles = [
            WorkloadProfile::AgentWorkspace,
            WorkloadProfile::CudaDev,
            WorkloadProfile::LlmInference,
            WorkloadProfile::MediaPipeline,
            WorkloadProfile::NestedDocker,
        ];
        let backends = [
            MachineBackend::Microvm,
            MachineBackend::Container,
            MachineBackend::Process,
        ];
        for profile in profiles {
            for backend in backends {
                let Ok(spec) =
                    resolve_profile(profile, backend, &docker_machines(), 1, Some("sm_90"))
                else {
                    continue;
                };
                for mount in &spec.mounts {
                    assert!(
                        !mount.source.contains("docker.sock"),
                        "{profile:?}/{backend:?}: {mount:?}"
                    );
                    assert!(
                        !mount.destination.contains("docker.sock"),
                        "{profile:?}/{backend:?}: {mount:?}"
                    );
                }
                // The dockerd unit's socket paths are guest-internal
                // (no host bind source exists anywhere on the spec).
                for service in &spec.services {
                    for arg in &service.argv {
                        assert!(
                            !arg.starts_with("/host") && !arg.contains("/var/run/docker.sock:/"),
                            "{profile:?}/{backend:?}: {arg:?}"
                        );
                    }
                }
            }
        }
        // And the declared daemon is undeniably the isolated guest one.
        let spec = resolve_profile(
            WorkloadProfile::NestedDocker,
            MachineBackend::Microvm,
            &docker_machines(),
            0,
            None,
        )
        .unwrap();
        assert_eq!(spec.services.len(), 1);
        assert_eq!(spec.services[0].name, "dockerd");
        assert!(spec.services[0].restart_on_exit);
    }
}

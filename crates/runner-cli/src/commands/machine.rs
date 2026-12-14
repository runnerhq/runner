//! `runner machine`: persistent named sandbox machines for
//! agents. Thin layer over [`MachineRuntime`] (slots, forks, and
//! lifecycle live there); parsing and rendering are pure for
//! tests.

use std::path::{Component, Path, PathBuf};

use runner_core::config::RunnerConfig;
use runner_core::fs::machine::{
    check_control_transition, parse_control_action, validate_machine_exec, validate_machine_name,
    MachineBackend, MachineControlAction, MachineRecord, MachineState, WorkloadProfile,
};
use runner_sandbox::machine_runtime::MachineRuntime;

// Single source of truth for create-spec parsing/validation,
// shared with the control plane (re-exported for CLI callers).
pub use runner_sandbox::machine_runtime::{
    build_create_spec, parse_backend, parse_profile, parse_root_mode, resolve_backend,
    MachineCreateOptions,
};

/// Default `machine exec` timeout when `--timeout-secs` is omitted.
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 300;

/// Open the machine runtime from `[sandbox.machines]`.
pub fn open_machine_runtime(config: &RunnerConfig) -> Result<MachineRuntime, String> {
    MachineRuntime::open(&config.sandbox.machines)
}

/// Resolve a `machine exec --cwd` against the machine workspace.
/// Lexical confinement first (`.`/`..`/absolute paths fail
/// closed), then a canonical prefix check when the target
/// exists (both sides canonicalized, so symlinked parents like
/// macOS `/tmp` compare correctly).
pub fn resolve_machine_cwd(workspace: &Path, cwd: Option<&str>) -> Result<PathBuf, String> {
    let Some(cwd) = cwd else {
        return Ok(workspace.to_path_buf());
    };
    if cwd.trim().is_empty() {
        return Err("machine exec --cwd must not be blank".to_string());
    }
    let mut resolved = workspace.to_path_buf();
    let mut depth = 0u32;
    for component in Path::new(cwd).components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                return Err(format!(
                    "machine exec --cwd must be workspace-relative: {cwd:?}"
                ));
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(format!("machine exec --cwd escapes the workspace: {cwd:?}"));
                }
                resolved.pop();
                depth -= 1;
            }
            Component::Normal(part) => {
                resolved.push(part);
                depth += 1;
            }
        }
    }
    if resolved.exists() {
        let canonical = resolved
            .canonicalize()
            .map_err(|e| format!("machine exec --cwd not usable: {e}"))?;
        let base = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf());
        if !canonical.starts_with(&base) {
            return Err(format!("machine exec --cwd escapes the workspace: {cwd:?}"));
        }
        return Ok(canonical);
    }
    Ok(resolved)
}

/// Validate a full machine exec request (name, timeout, argv).
pub fn validate_exec_request(name: &str, timeout_secs: u64, argv: &[String]) -> Result<(), String> {
    validate_machine_name(name)?;
    validate_machine_exec(timeout_secs, argv)
}

/// Apply one lifecycle control action to a loaded record,
/// returning the transitioned record. `Remove` is rejected here
/// (it deletes the slot instead of transitioning state).
pub fn apply_control_action(
    runtime: &MachineRuntime,
    record: &MachineRecord,
    action: MachineControlAction,
) -> Result<MachineRecord, String> {
    let target = check_control_transition(record.state, action)?;
    runtime.store().update_state(&record.name, target)
}

/// Lowercase state for text rendering.
pub fn format_state(state: MachineState) -> &'static str {
    match state {
        MachineState::Created => "created",
        MachineState::Running => "running",
        MachineState::Paused => "paused",
        MachineState::Stopped => "stopped",
        MachineState::Failed => "failed",
    }
}

fn backend_name(backend: MachineBackend) -> &'static str {
    match backend {
        MachineBackend::Microvm => "microvm",
        MachineBackend::Container => "container",
        MachineBackend::Process => "process",
    }
}

fn profile_name(profile: WorkloadProfile) -> &'static str {
    match profile {
        WorkloadProfile::AgentWorkspace => "agent-workspace",
        WorkloadProfile::CudaDev => "cuda-dev",
        WorkloadProfile::LlmInference => "llm-inference",
        WorkloadProfile::MediaPipeline => "media-pipeline",
        WorkloadProfile::NestedDocker => "nested-docker",
    }
}

/// Human-readable machine listing (sorted by the store, one per line).
pub fn render_list_text(records: &[MachineRecord]) -> String {
    if records.is_empty() {
        return "no machines\n".to_string();
    }
    let mut out = String::new();
    for record in records {
        out.push_str(&format!(
            "{} {}/{} {} (vcpus {} mem {}MiB gpus {})\n",
            record.name,
            backend_name(record.backend),
            profile_name(record.profile),
            format_state(record.state),
            record.vcpu_count,
            record.mem_size_mib,
            record.gpu_count,
        ));
    }
    out
}

/// Machine-readable machine listing.
pub fn render_list_json(records: &[MachineRecord]) -> String {
    serde_json::to_string_pretty(records).unwrap_or_else(|_| "[]".to_string())
}

/// Human-readable single-machine detail.
pub fn render_inspect_text(record: &MachineRecord) -> String {
    let mut out = format!(
        "machine '{}' ({}).\n  backend: {}\n  profile: {}\n  state: {}\n  vcpus: {}\n  mem: {}MiB\n  gpus: {}",
        record.name,
        record.id,
        backend_name(record.backend),
        profile_name(record.profile),
        format_state(record.state),
        record.vcpu_count,
        record.mem_size_mib,
        record.gpu_count,
    );
    if let Some(sku) = &record.gpu_sku {
        out.push_str(&format!("\n  gpu_sku: {sku}"));
    }
    if let Some(parent) = &record.parent_machine {
        out.push_str(&format!(
            "\n  parent: {parent} (generation {})",
            record.fork_generation
        ));
    }
    if let Some(tenant) = &record.tenant_id {
        out.push_str(&format!("\n  tenant: {tenant}"));
    }
    out.push_str(&format!("\n  vsock_cid: {}\n", record.vsock_cid));
    out
}

/// Machine-readable single-machine detail.
pub fn render_inspect_json(record: &MachineRecord) -> String {
    serde_json::to_string_pretty(record).unwrap_or_else(|_| "{}".to_string())
}

/// Human-readable create/fork outcome.
pub fn render_create_text(record: &MachineRecord) -> String {
    format!(
        "machine '{}' created ({}/{}).\n",
        record.name,
        backend_name(record.backend),
        profile_name(record.profile),
    )
}

/// Human-readable fork outcome.
pub fn render_fork_text(parent: &str, record: &MachineRecord) -> String {
    format!(
        "machine '{}' forked from '{parent}' (generation {}).\n",
        record.name, record.fork_generation,
    )
}

/// Human-readable control outcome.
pub fn render_control_text(name: &str, from: MachineState, to: MachineState) -> String {
    format!(
        "machine '{name}': {} -> {}.\n",
        format_state(from),
        format_state(to)
    )
}

/// Human-readable removal.
pub fn render_remove_text(name: &str) -> String {
    format!("removed machine '{name}'.\n")
}

/// Human-readable attach endpoints. Reports where the live
/// session lives (vsock CID, supervisor pid, workspace). Used for
/// `--endpoints`, the process backend, and non-TTY stdio; live
/// TTYs on Unix take the interactive shell path instead.
pub fn render_attach_text(name: &str, record: &MachineRecord, workspace: &Path) -> String {
    format!(
        "machine '{name}' endpoints ({}):\n  vsock_cid: {}\n  pid: {}\n  workspace: {}\n",
        backend_name(record.backend),
        record.vsock_cid,
        record.pid,
        workspace.display(),
    )
}

/// Control action from a CLI subcommand name (shared with MCP's
/// `machine_control` vocabulary minus the reads).
pub fn control_action_from_name(action: &str) -> Result<MachineControlAction, String> {
    parse_control_action(action)
}

/// True when `machine attach` prints endpoints instead of driving
/// an interactive shell: `--endpoints`, the process backend
/// (no backend PTY), or stdio that is not a live TTY without a
/// `--shell` override.
pub fn should_print_attach_endpoints(
    backend: MachineBackend,
    endpoints_flag: bool,
    shell_override: bool,
    stdin_tty: bool,
    stdout_tty: bool,
) -> bool {
    endpoints_flag
        || backend == MachineBackend::Process
        || ((!stdin_tty || !stdout_tty) && !shell_override)
}

/// Forward host `SIGWINCH` terminal resizes to a streaming
/// MicroVM attach: each signal re-reads the host winsize and
/// queues it for the PTY driver. Unix-only; the sender task
/// ends when the receiver drops (or signals are unavailable).
#[cfg(unix)]
pub fn spawn_winch_forwarder() -> tokio::sync::mpsc::UnboundedReceiver<(u16, u16)> {
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut wins = match signal(SignalKind::window_change()) {
            Ok(wins) => wins,
            Err(_) => return,
        };
        while wins.recv().await.is_some() {
            let size = runner_sandbox::machine_runtime::host_winsize_pty_spec();
            if tx.send((size.cols, size.rows)).is_err() {
                break;
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use runner_core::config::SandboxMachinesConfig;
    use runner_core::fs::machine::{NewMachineSpec, RootMode};
    use runner_sandbox::profiles::AgentHarnessPreset;
    use std::collections::HashMap;

    fn machines_config() -> SandboxMachinesConfig {
        SandboxMachinesConfig::default()
    }

    fn opts<'a>(
        backend: &'a str,
        profile: &'a str,
        agent: Option<&'a str>,
    ) -> MachineCreateOptions<'a> {
        MachineCreateOptions {
            backend,
            profile,
            agent,
            root: "unprivileged",
            gpu_count: 0,
            gpu_sku: None,
            vcpus: 2,
            mem_mib: 2048,
            services: false,
        }
    }

    fn record(name: &str) -> MachineRecord {
        MachineRecord {
            name: name.to_string(),
            id: "mach-test".to_string(),
            parent_machine: None,
            fork_generation: 0,
            backend: MachineBackend::Process,
            profile: WorkloadProfile::AgentWorkspace,
            state: MachineState::Running,
            root_access: RootMode::Unprivileged,
            services_enabled: false,
            docker_enabled: false,
            gpu_sku: None,
            gpu_count: 0,
            vcpu_count: 2,
            mem_size_mib: 2048,
            vsock_cid: 10,
            pid: 1234,
            created_secs: 0,
            updated_secs: 0,
            snapshot_count: 0,
            env: HashMap::new(),
            tenant_id: None,
        }
    }

    #[test]
    fn backend_profile_and_root_parse_strictly() {
        assert_eq!(parse_backend("auto"), Ok(None));
        assert_eq!(parse_backend("microvm"), Ok(Some(MachineBackend::Microvm)));
        assert!(parse_backend("kvm").is_err());
        assert_eq!(
            resolve_backend("auto", "process"),
            Ok(MachineBackend::Process)
        );
        assert_eq!(
            resolve_backend("container", "process"),
            Ok(MachineBackend::Container)
        );
        assert_eq!(resolve_backend("auto", "auto"), Ok(MachineBackend::Process));
        assert_eq!(
            resolve_backend("auto", "microvm"),
            Ok(MachineBackend::Microvm)
        );
        assert_eq!(parse_profile("cuda-dev"), Ok(WorkloadProfile::CudaDev));
        assert!(parse_profile("gpu").is_err());
        assert_eq!(parse_root_mode("guest-root"), Ok(RootMode::GuestRoot));
        assert!(parse_root_mode("root").is_err());
    }

    #[test]
    fn create_spec_carries_agent_env_and_validates_profile() {
        let spec = build_create_spec(
            "dev",
            &opts("process", "agent-workspace", Some("codex")),
            &machines_config(),
        )
        .unwrap();
        assert_eq!(spec.backend, MachineBackend::Process);
        assert_eq!(spec.env.get("RUNNER_AGENT_HARNESS").unwrap(), "codex");
        assert_eq!(spec.env.get("HOME").unwrap(), "/workspace/.agent-home");
        // GPU profile with zero devices fails closed.
        assert!(
            build_create_spec("g", &opts("microvm", "cuda-dev", None), &machines_config()).is_err()
        );
        // Bad names and zero resources fail closed.
        assert!(build_create_spec(
            "../x",
            &opts("process", "agent-workspace", None),
            &machines_config()
        )
        .is_err());
        let mut zero_cpu = opts("process", "agent-workspace", None);
        zero_cpu.vcpus = 0;
        assert!(build_create_spec("z", &zero_cpu, &machines_config()).is_err());
        assert!(AgentHarnessPreset::parse("nope").is_err());
        let _ = NewMachineSpec::named(
            "n",
            MachineBackend::Process,
            WorkloadProfile::AgentWorkspace,
        );
    }

    #[test]
    fn exec_cwd_confinement_rejects_escapes() {
        let workspace = Path::new("/machines/dev/workspace");
        assert_eq!(
            resolve_machine_cwd(workspace, None).unwrap(),
            workspace.to_path_buf()
        );
        assert_eq!(
            resolve_machine_cwd(workspace, Some("src/app")).unwrap(),
            workspace.join("src/app")
        );
        assert!(resolve_machine_cwd(workspace, Some("..")).is_err());
        assert!(resolve_machine_cwd(workspace, Some("a/../../..")).is_err());
        assert!(resolve_machine_cwd(workspace, Some("/etc")).is_err());
        assert!(resolve_machine_cwd(workspace, Some("  ")).is_err());
        assert!(validate_exec_request("dev", 30, &["echo".to_string()]).is_ok());
        assert!(validate_exec_request("../dev", 30, &["echo".to_string()]).is_err());
        assert!(validate_exec_request("dev", 0, &["echo".to_string()]).is_err());
    }

    #[test]
    fn renders_cover_list_inspect_control_and_attach() {
        assert_eq!(render_list_text(&[]), "no machines\n");
        let text = render_list_text(&[record("a"), record("b")]);
        assert!(text.contains("a process/agent-workspace running"), "{text}");
        let json: serde_json::Value =
            serde_json::from_str(&render_list_json(&[record("a")])).unwrap();
        assert_eq!(json[0]["name"], "a");
        let inspect = render_inspect_text(&record("a"));
        assert!(inspect.contains("machine 'a'"), "{inspect}");
        assert!(inspect.contains("vsock_cid: 10"), "{inspect}");
        let inspect_json: serde_json::Value =
            serde_json::from_str(&render_inspect_json(&record("a"))).unwrap();
        assert_eq!(inspect_json["vsock_cid"], 10);
        assert!(render_create_text(&record("a")).contains("'a' created"));
        assert!(render_fork_text("a", &record("b")).contains("forked from 'a'"));
        assert_eq!(
            render_control_text("a", MachineState::Created, MachineState::Running),
            "machine 'a': created -> running.\n"
        );
        assert_eq!(render_remove_text("a"), "removed machine 'a'.\n");
        let attach = render_attach_text("a", &record("a"), Path::new("/w"));
        assert!(attach.contains("vsock_cid: 10"), "{attach}");
        assert_eq!(
            control_action_from_name("pause"),
            Ok(MachineControlAction::Pause)
        );
    }

    #[test]
    fn attach_endpoints_gate_covers_backends_flags_and_ttys() {
        use runner_core::fs::machine::MachineBackend;
        // --endpoints always prints, even on a live TTY.
        for backend in [
            MachineBackend::Process,
            MachineBackend::Container,
            MachineBackend::Microvm,
        ] {
            assert!(should_print_attach_endpoints(
                backend, true, false, true, true
            ));
            assert!(should_print_attach_endpoints(
                backend, true, true, false, false
            ));
        }
        // Process backend always prints (no backend PTY).
        assert!(should_print_attach_endpoints(
            MachineBackend::Process,
            false,
            true,
            true,
            true
        ));
        // Non-TTY stdio prints unless --shell overrides.
        for backend in [MachineBackend::Container, MachineBackend::Microvm] {
            assert!(should_print_attach_endpoints(
                backend, false, false, false, true
            ));
            assert!(should_print_attach_endpoints(
                backend, false, false, true, false
            ));
            assert!(!should_print_attach_endpoints(
                backend, false, true, false, false
            ));
            // Live TTY on container/microvm goes interactive.
            assert!(!should_print_attach_endpoints(
                backend, false, false, true, true
            ));
        }
    }
}

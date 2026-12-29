//! Production [`AgentTools`]
//! implementation: delegates the Phase 8 MCP tools to the existing
//! `doctor`, `provider`, and local-execution modules (plus Phase 10
//! cloud management over daemon IPC) so CLI and MCP output can never
//! drift apart.

use std::time::{Duration, Instant};

use runner_core::config::RunnerConfig;
use runner_core::ipc::{ipc_call_with, resolve_sock_path};
use runner_core::mcp::reservation::ReservationRequest;
use runner_core::mcp::tools::{AgentTools, ToolError};

use crate::doctor::{render_json, run_all};
use crate::provider::{test_provider, ProviderName};

/// Resolve the AF1 network profile for a container launch.
pub fn resolve_container_network_profile(
    config: &RunnerConfig,
    no_network: bool,
) -> Result<Option<runner_sandbox::network::NetworkProfile>, String> {
    if no_network
        && (!config.security.egress_allow_domains.is_empty()
            || !config.security.egress_allow_cidrs.is_empty())
    {
        return Err(
            "no_network conflicts with egress_allow_domains or egress_allow_cidrs".to_string(),
        );
    }
    runner_sandbox::network::build_profile_from_flags(
        config.security.network_egress_filtering,
        config.security.egress_offline,
        &config.security.egress_allow_domains,
        &config.security.egress_allow_cidrs,
    )
}

/// Agent tools backed by the real doctor/provider/exec implementations.
/// Daemon-backed tools go over IPC; [`with_sock_path`](Self::with_sock_path)
/// redirects them at an isolated socket for tests.
#[derive(Debug)]
pub struct CliAgentTools {
    config: RunnerConfig,
    sock_path: Option<std::path::PathBuf>,
}

impl CliAgentTools {
    pub fn new(config: RunnerConfig) -> Self {
        Self {
            config,
            sock_path: None,
        }
    }

    pub fn with_sock_path(mut self, path: std::path::PathBuf) -> Self {
        self.sock_path = Some(path);
        self
    }

    fn sock(&self) -> std::path::PathBuf {
        self.sock_path.clone().unwrap_or_else(resolve_sock_path)
    }

    /// Call one daemon method. Transport failure maps to
    /// [`ToolError::offline`] (the dispatcher falls back to local
    /// state); daemon error payloads map to params/internal errors
    /// and never fall back.
    async fn daemon(
        &self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ToolError> {
        let sock = self.sock();
        let res = ipc_call_with(&sock, method, params).await.map_err(|_| {
            ToolError::offline(format!("daemon not reachable at {}", sock.display()))
        })?;
        if let Some(err) = res.get("error") {
            let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(-32603);
            let message = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown daemon error")
                .to_string();
            if code == -32602 {
                return Err(ToolError::invalid_params(message));
            }
            return Err(ToolError::internal(format!("daemon error: {message}")));
        }
        Ok(res["result"].clone())
    }

    /// Assemble one container launch from a normalized exec request.
    /// Device flags pass through; CDI directories stay on config.
    fn container_launch(
        &self,
        request: &runner_core::mcp::tools::ExecRequest,
        volumes: Vec<runner_sandbox::oci::OciVolume>,
        image: String,
        env: Option<Vec<String>>,
    ) -> Result<runner_sandbox::oci::ContainerLaunch, ToolError> {
        use runner_sandbox::oci::ContainerLaunch;
        Ok(ContainerLaunch {
            runtime_override: self.config.sandbox.container.runtime_path.clone(),
            command: request.command.clone(),
            timeout: Duration::from_secs(request.timeout_secs),
            volumes,
            network_egress_filtering: self.config.security.network_egress_filtering,
            network_profile: resolve_container_network_profile(
                &self.config,
                request.no_network || self.config.sandbox.container.no_network,
            )
            .map_err(ToolError::invalid_params)?,
            image,
            no_network: request.no_network || self.config.sandbox.container.no_network,
            env,
            auto_pull: self.config.sandbox.container.auto_pull,
            layer_cache_dir: self.config.sandbox.container.cache_dir.clone(),
            gc_policy: Some(runner_sandbox::oci::gc::GcPolicy::from_config(
                &self.config.storage.gc,
            )),
            gpus: request.gpus.clone(),
            kvm: request.kvm,
            kvm_path: None,
            strict_devices: runner_core::config::is_strict(request.strict_devices, &self.config),
            cdi_dirs: self.config.sandbox.container.cdi_dirs.clone(),
        })
    }

    /// Container-tier exec: resolve image/volumes against config, run
    /// captured. Agent env merges over the allowlisted host baseline
    /// (unlike the process tier, the full host environment is never
    /// inherited); mounts and env keys are validated pre-spawn.
    async fn exec_container(
        &self,
        request: runner_core::mcp::tools::ExecRequest,
    ) -> Result<serde_json::Value, ToolError> {
        use runner_sandbox::oci::{
            execute_container_captured, parse_volume_spec, resolve_container_image,
        };

        let mut volumes = Vec::with_capacity(request.volumes.len());
        for spec in &request.volumes {
            match parse_volume_spec(spec) {
                Ok(volume) => {
                    validate_agent_volume(&volume)?;
                    volumes.push(volume);
                }
                Err(e) => return Err(ToolError::invalid_params(e)),
            }
        }
        let image =
            match resolve_container_image(request.image.as_deref(), &self.config.sandbox.container)
            {
                Ok(image) => image,
                Err(e) => return Err(ToolError::invalid_params(e)),
            };
        validate_agent_env(&request.env)?;
        let mut env = safe_container_host_env();
        for (key, value) in &request.env {
            env.insert(key.clone(), value.clone());
        }
        let launch = self.container_launch(
            &request,
            volumes,
            image,
            Some(env.into_iter().map(|(k, v)| format!("{k}={v}")).collect()),
        )?;
        let start = Instant::now();
        match execute_container_captured(launch).await {
            Ok(out) => Ok(serde_json::json!({
                "code": out.code,
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
                "elapsed_secs": start.elapsed().as_secs_f64(),
                "timeout": false,
            })),
            Err(e) => {
                if e.contains("timed out") {
                    Ok(serde_json::json!({
                        "timeout": true,
                        "elapsed_secs": start.elapsed().as_secs_f64(),
                    }))
                } else {
                    Err(ToolError::internal(e))
                }
            }
        }
    }
}

/// Host environment keys safe to inherit into container launches:
/// locale, timezone, temp dirs, terminal, user, and the tool cache.
/// Everything else (tokens, secrets, cloud credentials) stays out.
const SAFE_CONTAINER_HOST_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    "LOGNAME",
    "RUNNER_TOOL_CACHE",
];

/// Keep only the allowlisted baseline keys from host environment
/// pairs. Pure over its input so tests can prove secrets never pass
/// without touching the process environment.
fn filter_container_host_env(
    vars: impl Iterator<Item = (String, String)>,
) -> std::collections::HashMap<String, String> {
    let mut env = std::collections::HashMap::new();
    for (key, value) in vars {
        if SAFE_CONTAINER_HOST_ENV_KEYS.contains(&key.as_str()) {
            env.insert(key, value);
        }
    }
    env
}

/// Baseline host environment for container launches: only harmless
/// runtime vars cross the boundary, never tokens or secrets.
fn safe_container_host_env() -> std::collections::HashMap<String, String> {
    filter_container_host_env(std::env::vars())
}

/// Reject dangerous explicit env keys fail-closed: dynamic-linker
/// and shell-startup hooks must never reach a spawned process or
/// container.
fn validate_agent_env(env: &[(String, String)]) -> Result<(), ToolError> {
    for (key, _) in env {
        if matches!(
            key.as_str(),
            "LD_PRELOAD"
                | "LD_LIBRARY_PATH"
                | "DYLD_INSERT_LIBRARIES"
                | "DYLD_LIBRARY_PATH"
                | "BASH_ENV"
        ) {
            return Err(ToolError::invalid_params(format!(
                "rejected env key: {key}"
            )));
        }
    }
    Ok(())
}

/// Lexically normalize a bind-mount source (`.` popped, `..` clamped
/// at the root) without touching disk.
fn normalize_mount_source(source: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut normalized = std::path::PathBuf::new();
    for component in source.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(Component::RootDir),
            Component::CurDir => {}
            Component::ParentDir => {
                // Clamp at the anchor: only a trailing normal
                // component is removable, never the root/prefix.
                if normalized.file_name().is_some() {
                    normalized.pop();
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

/// Reject bind mounts targeting sensitive host roots, the container
/// socket, or credential directories (after lexical normalization).
/// Ordinary workspace and temp paths pass through.
fn validate_agent_volume(volume: &runner_sandbox::oci::OciVolume) -> Result<(), ToolError> {
    use std::path::Component;
    let denied = |detail: &str| {
        ToolError::invalid_params(format!(
            "rejected container mount source {}: {detail}",
            volume.source.display()
        ))
    };
    let normalized = normalize_mount_source(&volume.source);
    if normalized == std::path::Path::new("/") {
        return Err(denied("must not mount the host root"));
    }
    for root in ["/proc", "/sys", "/dev", "/etc", "/var/run/docker.sock"] {
        if normalized.starts_with(root) {
            return Err(denied("sensitive host path"));
        }
    }
    let parts: Vec<String> = normalized
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    for (index, part) in parts.iter().enumerate() {
        if matches!(part.as_str(), ".ssh" | ".aws" | ".runner") {
            return Err(denied("credential directory"));
        }
        if part == ".config" && parts.get(index + 1).is_some_and(|next| next == "runner") {
            return Err(denied("credential directory"));
        }
    }
    Ok(())
}

/// Merge resolved placement env under explicit agent env:
/// stated keys win, selection fills the rest.
fn merge_placed_env(
    explicit: &[(String, String)],
    placed: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = explicit.to_vec();
    for (key, value) in placed {
        if !env.iter().any(|(have, _)| have == &key) {
            env.push((key, value));
        }
    }
    env
}

#[async_trait::async_trait]
impl AgentTools for CliAgentTools {
    async fn diagnose(
        &self,
        egress: bool,
        enterprise: bool,
    ) -> Result<serde_json::Value, ToolError> {
        // Reuse the CLI renderer, then parse back: MCP and `doctor
        // --format json` share one schema by construction.
        let checks = run_all(&self.config, enterprise, egress).await;
        serde_json::from_str(&render_json(&checks)).map_err(|e| ToolError::internal(e.to_string()))
    }

    async fn test_provider(&self, provider: &str) -> Result<serde_json::Value, ToolError> {
        // Core pre-validates the name; re-parse defensively so a direct
        // caller can never smuggle an unknown provider through.
        let name = ProviderName::from_name(provider).map_err(ToolError::invalid_params)?;
        let report = test_provider(name, &self.config).await;
        Ok(serde_json::json!({
            "provider": report.provider,
            "ok": report.ok,
            "lines": report.lines,
        }))
    }

    async fn exec(
        &self,
        request: runner_core::mcp::tools::ExecRequest,
    ) -> Result<serde_json::Value, ToolError> {
        if request.driver == "container" {
            return self.exec_container(request).await;
        }
        validate_agent_env(&request.env)?;
        let start = Instant::now();
        // Device overrides resolve to placement env; explicit agent
        // env wins key-by-key (stated intent beats selection).
        let mut env = request.env.clone();
        if request.selection_policy.is_some()
            || request.gpu_sku.is_some()
            || request.gpu_count.is_some()
        {
            let policy = request
                .selection_policy
                .unwrap_or(runner_core::mesh::peer::SelectionPolicy::BestFit);
            let placed = runner_providers::providers::local::resolve_device_env_with_count(
                policy,
                request.gpu_sku.as_deref(),
                request.gpu_count.unwrap_or(1),
            )
            .map_err(ToolError::invalid_params)?;
            env = merge_placed_env(&env, placed);
        }
        // Agents are untrusted: default to strict confinement and
        // require live egress enforcement instead of the local-exec
        // canary path.
        let strict = runner_core::config::is_untrusted_strict(false, &self.config);
        match runner_providers::providers::local::execute_captured_for_agent(
            &request.command,
            &env,
            strict,
            Duration::from_secs(request.timeout_secs),
        )
        .await
        {
            Ok(out) => Ok(serde_json::json!({
                "code": out.code,
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
                "elapsed_secs": start.elapsed().as_secs_f64(),
                "timeout": false,
            })),
            Err(e) => {
                let message = format!("{e:#}");
                if message.contains("timed out") {
                    // Timeouts are data, not RPC errors: the agent must be
                    // able to distinguish "slow" from "broken".
                    Ok(serde_json::json!({
                        "timeout": true,
                        "elapsed_secs": start.elapsed().as_secs_f64(),
                    }))
                } else {
                    Err(ToolError::internal(message))
                }
            }
        }
    }

    async fn manage_cloud(
        &self,
        action: &str,
        instance_id: Option<&str>,
    ) -> Result<serde_json::Value, ToolError> {
        // The MCP server's local state never tracks cloud nodes; the
        // daemon owns them, so every action goes over daemon IPC —
        // the same methods `runner cloud` uses.
        let (method, params) = match action {
            "list" => ("cloud_list", None),
            "purge" => ("cloud_purge", None),
            "terminate" => (
                "cloud_terminate",
                Some(serde_json::json!({ "instance_id": instance_id.unwrap_or("") })),
            ),
            other => {
                return Err(ToolError::invalid_params(format!(
                    "unknown action: '{other}'"
                )))
            }
        };
        let sock = self.sock();
        let res = ipc_call_with(&sock, method, params).await.map_err(|_| {
            ToolError::internal(format!("daemon not reachable at {}", sock.display()))
        })?;
        if let Some(err) = res.get("error") {
            let message = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown daemon error");
            return Err(ToolError::internal(format!("daemon error: {message}")));
        }
        let result = res["result"].clone();
        if action == "list" {
            let nodes = result["nodes"].as_array().cloned().unwrap_or_default();
            let providers = runner_core::mesh::cloud::BURST_PROVIDERS
                .iter()
                .copied()
                .filter(|provider| result["providers"][provider].as_bool().unwrap_or(false))
                .collect::<Vec<_>>();
            return Ok(serde_json::json!({
                "action": action,
                "active_nodes": nodes.len(),
                "nodes": nodes,
                "providers": providers,
                "spend_usd": result["spend_usd"],
                "max_monthly_spend_usd": result["max_monthly_spend_usd"],
                "spend_tracked": result["spend_tracked"],
            }));
        }
        Ok(result)
    }

    async fn cache_stats(&self) -> Result<serde_json::Value, ToolError> {
        // Same split as manage_cloud: the daemon owns the store, so this
        // goes over daemon IPC — the same method `runner cache` uses.
        let sock = self.sock();
        let res = ipc_call_with(&sock, "cache_stats", None)
            .await
            .map_err(|_| {
                ToolError::internal(format!("daemon not reachable at {}", sock.display()))
            })?;
        if res.get("error").is_some() {
            // Proxy not running in the daemon: honest disabled signal.
            return Ok(serde_json::json!({ "enabled": false }));
        }
        let Some(result) = res.get("result").and_then(|v| v.as_object()) else {
            return Ok(serde_json::json!({ "enabled": false }));
        };
        let mut out = serde_json::Value::Object(result.clone());
        out["enabled"] = serde_json::Value::Bool(true);
        Ok(out)
    }

    async fn reserve(&self, request: ReservationRequest) -> Result<serde_json::Value, ToolError> {
        let out = self
            .daemon(
                "reserve",
                Some(serde_json::json!({
                    "cores": request.cores,
                    // Legacy units for old daemons (exact ram round-trip;
                    // minutes round up, over-holding conservatively).
                    "ram_gb": request.memory_mb as f64 / 1024.0,
                    "duration_minutes": request.duration_secs.div_ceil(60),
                    "memory_mb": request.memory_mb,
                    "duration_secs": request.duration_secs,
                    "priority": request.priority,
                    "reason": request.reason.clone(),
                })),
            )
            .await?;
        // Adapt the IPC shape to the MCP shape, preferring canonical
        // daemon echoes and falling back to request values (old
        // daemons echo v1 inputs only).
        Ok(serde_json::json!({
            "reservation_id": out["reservation_id"],
            "cores": out["cores"],
            "ram_mb": out.get("ram_mb").cloned()
                .unwrap_or(serde_json::json!(request.memory_mb)),
            "priority": out.get("priority").cloned()
                .unwrap_or(serde_json::json!("normal")),
            "duration_secs": out.get("duration_secs").cloned()
                .unwrap_or(serde_json::json!(request.duration_secs)),
            "preempted": out.get("preempted").cloned()
                .unwrap_or(serde_json::json!([])),
            "reason": request.reason,
        }))
    }

    async fn release(&self, reservation_id: &str) -> Result<serde_json::Value, ToolError> {
        let out = self
            .daemon(
                "release",
                Some(serde_json::json!({ "reservation_id": reservation_id })),
            )
            .await?;
        if out["found"].as_bool().unwrap_or(false) {
            Ok(serde_json::json!({ "released": reservation_id }))
        } else {
            Err(ToolError::invalid_params(format!(
                "unknown reservation_id: {reservation_id}"
            )))
        }
    }

    async fn throttle(
        &self,
        level: &str,
        duration_minutes: u64,
    ) -> Result<serde_json::Value, ToolError> {
        self.daemon(
            "throttle_set",
            Some(serde_json::json!({
                "level": level,
                "duration_minutes": duration_minutes,
            })),
        )
        .await
    }

    async fn drain(&self, node_id: &str, reason: &str) -> Result<serde_json::Value, ToolError> {
        self.daemon(
            "drain",
            Some(serde_json::json!({ "node_id": node_id, "reason": reason })),
        )
        .await
        .map(|out| serde_json::json!({ "drained": out["node_id"] }))
    }

    async fn request_cloud(
        &self,
        provider: &str,
        max_instances: u32,
        duration_hours: f64,
        reason: &str,
    ) -> Result<serde_json::Value, ToolError> {
        self.daemon(
            "cloud_capacity",
            Some(serde_json::json!({
                "provider": provider,
                "max_instances": max_instances,
                "duration_hours": duration_hours,
                "reason": reason,
            })),
        )
        .await
    }

    async fn ci_status(&self) -> Result<serde_json::Value, ToolError> {
        self.daemon("ci_status", None).await
    }

    async fn fleet_topology(&self) -> Result<serde_json::Value, ToolError> {
        self.daemon("fleet_topology", None).await
    }

    async fn machine_create(
        &self,
        args: &runner_core::mcp::tools::MachineCreateArgs,
    ) -> Result<serde_json::Value, ToolError> {
        use crate::commands::machine::{
            build_create_spec, open_machine_runtime, MachineCreateOptions,
        };

        // Direct-local: machine slots live on disk (serialized by the
        // store lock), so MCP and CLI share one truth without a
        // daemon round-trip — unlike cloud/cache state, which lives
        // in daemon memory.
        let runtime = open_machine_runtime(&self.config).map_err(ToolError::internal)?;
        let spec = build_create_spec(
            &args.name,
            &MachineCreateOptions {
                backend: args.backend.as_deref().unwrap_or("auto"),
                profile: args.profile.as_deref().unwrap_or("agent-workspace"),
                agent: args.agent.as_deref(),
                root: args.root.as_deref().unwrap_or("unprivileged"),
                gpu_count: args.gpu_count.unwrap_or(0),
                gpu_sku: args.gpu_sku.as_deref(),
                vcpus: args.vcpus.unwrap_or(2),
                mem_mib: args.mem_mib.unwrap_or(2048),
                services: args.services.unwrap_or(false),
            },
            &self.config.sandbox.machines,
        )
        .map_err(ToolError::invalid_params)?;
        let record = runtime.create_machine(&spec).map_err(ToolError::internal)?;
        serde_json::to_value(&record).map_err(|e| ToolError::internal(e.to_string()))
    }

    async fn machine_fork(
        &self,
        args: &runner_core::mcp::tools::MachineForkArgs,
    ) -> Result<serde_json::Value, ToolError> {
        use crate::commands::machine::open_machine_runtime;

        let runtime = open_machine_runtime(&self.config).map_err(ToolError::internal)?;
        let record = runtime
            .fork_machine(&args.parent, &args.fork_name)
            .await
            .map_err(ToolError::internal)?;
        serde_json::to_value(&record).map_err(|e| ToolError::internal(e.to_string()))
    }

    async fn machine_exec(
        &self,
        args: &runner_core::mcp::tools::MachineExecArgs,
    ) -> Result<serde_json::Value, ToolError> {
        use crate::commands::machine::open_machine_runtime;
        use runner_sandbox::machine_runtime::MachineExecOptions;

        let runtime = open_machine_runtime(&self.config).map_err(ToolError::internal)?;
        let timeout_secs = args
            .timeout_secs
            .unwrap_or(runner_core::mcp::tools::DEFAULT_MACHINE_EXEC_TIMEOUT_SECS);
        let start = Instant::now();
        // All backends through the runtime: captured stdio (never
        // inherited — that would corrupt the MCP stream), timeouts
        // reported as data with the full shape.
        match runtime
            .exec_in_machine(
                &args.name,
                &MachineExecOptions {
                    argv: args.command.clone(),
                    cwd: args.cwd.clone(),
                    env: Vec::new(),
                    timeout: Duration::from_secs(timeout_secs),
                    pty: None,
                },
            )
            .await
        {
            Ok(out) => Ok(serde_json::json!({
                "code": out.code,
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
                "elapsed_secs": start.elapsed().as_secs_f64(),
                "timeout": out.timed_out,
            })),
            Err(message) => Err(classify_machine_exec_error(&message)),
        }
    }

    async fn machine_control(
        &self,
        args: &runner_core::mcp::tools::MachineControlArgs,
    ) -> Result<serde_json::Value, ToolError> {
        use crate::commands::machine::open_machine_runtime;

        let runtime = open_machine_runtime(&self.config).map_err(ToolError::internal)?;
        match args.action.trim().to_ascii_lowercase().as_str() {
            "list" => {
                let records = runtime
                    .store()
                    .list_machines()
                    .map_err(ToolError::internal)?;
                serde_json::to_value(&records).map_err(|e| ToolError::internal(e.to_string()))
            }
            "inspect" => {
                // Dispatch validation guarantees a name for reads.
                let name = args.name.as_deref().unwrap_or("");
                let record = runtime
                    .store()
                    .load_machine(name)
                    .map_err(ToolError::internal)?;
                serde_json::to_value(&record).map_err(|e| ToolError::internal(e.to_string()))
            }
            action => {
                let name = args.name.as_deref().unwrap_or("");
                let parsed = runner_core::fs::machine::parse_control_action(action)
                    .map_err(ToolError::invalid_params)?;
                // Load first so unknown slots stay `-32603`, and
                // pre-validate the transition so illegal moves stay
                // `-32602`; the runtime then drives the real effect.
                let record = runtime
                    .store()
                    .load_machine(name)
                    .map_err(ToolError::internal)?;
                if parsed != runner_core::fs::machine::MachineControlAction::Remove {
                    runner_core::fs::machine::check_control_transition(record.state, parsed)
                        .map_err(ToolError::invalid_params)?;
                }
                let updated = runtime
                    .control_persistent_machine(name, parsed)
                    .await
                    .map_err(|e| {
                        if e.contains("cannot ") && e.contains(" from state ") {
                            ToolError::invalid_params(e)
                        } else {
                            ToolError::internal(e)
                        }
                    })?;
                if parsed == runner_core::fs::machine::MachineControlAction::Remove {
                    Ok(serde_json::json!({ "removed": name }))
                } else {
                    serde_json::to_value(&updated).map_err(|e| ToolError::internal(e.to_string()))
                }
            }
        }
    }
}

/// Map a machine-exec failure onto MCP codes: invalid input,
/// unrunning slots, offline supervisors, and cwd escapes are
/// invalid params (`-32602`); unknown slots, store failures, and
/// runtime failures are internal (`-32603`).
fn classify_machine_exec_error(message: &str) -> ToolError {
    if message.contains("need running")
        || message.contains("offline")
        || message.contains("cwd")
        || message.contains("timeout_secs")
        || message.contains("needs a command")
        || message.contains("must not be blank")
        || message.contains("workspace-relative")
        || message.contains("pty")
    {
        return ToolError::invalid_params(message.to_string());
    }
    ToolError::internal(message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use runner_core::mcp::tools::{AgentTools, ExecRequest};

    #[test]
    fn placed_env_merges_under_explicit_keys() {
        let explicit = vec![("CUDA_VISIBLE_DEVICES".to_string(), "3".to_string())];
        let placed = vec![
            ("CUDA_VISIBLE_DEVICES".to_string(), "0".to_string()),
            ("CUDA_DEVICE_ORDER".to_string(), "PCI_BUS_ID".to_string()),
        ];
        let merged = merge_placed_env(&explicit, placed);
        // Stated key wins; selection fills the rest.
        assert_eq!(
            merged,
            vec![
                ("CUDA_VISIBLE_DEVICES".to_string(), "3".to_string()),
                ("CUDA_DEVICE_ORDER".to_string(), "PCI_BUS_ID".to_string()),
            ]
        );
        assert_eq!(
            merge_placed_env(&[], vec![("A".to_string(), "b".to_string())]),
            vec![("A".to_string(), "b".to_string())]
        );
    }

    fn container_request() -> ExecRequest {
        ExecRequest {
            command: vec!["true".to_string()],
            timeout_secs: 10,
            env: vec![],
            driver: "container".to_string(),
            image: Some("test:latest".to_string()),
            no_network: false,
            volumes: vec![],
            gpus: vec![],
            kvm: false,
            strict_devices: false,
            selection_policy: None,
            gpu_sku: None,
            gpu_count: None,
        }
    }

    #[test]
    fn container_launch_threads_gpu_kvm_and_strict_devices() {
        let mut config = RunnerConfig::default();
        config.sandbox.container.cdi_dirs = Some(vec![std::path::PathBuf::from("/etc/cdi")]);
        let agent = CliAgentTools::new(config);
        let mut request = container_request();
        request.gpus = vec!["nvidia.com/gpu=0".to_string(), "all".to_string()];
        request.kvm = true;
        request.strict_devices = true;
        let launch = agent
            .container_launch(&request, Vec::new(), "img:test".to_string(), None)
            .unwrap();
        assert_eq!(
            launch.gpus,
            vec!["nvidia.com/gpu=0".to_string(), "all".to_string()]
        );
        assert!(launch.kvm);
        assert!(launch.strict_devices);
        // Config strict applies when the request leaves the flag off.
        let mut strict_config = RunnerConfig::default();
        strict_config.sandbox.strict = true;
        let strict_agent = CliAgentTools::new(strict_config);
        let mut loose = container_request();
        loose.strict_devices = false;
        let from_config = strict_agent
            .container_launch(&loose, Vec::new(), "img:test".to_string(), None)
            .unwrap();
        assert!(from_config.strict_devices);
        assert_eq!(launch.kvm_path, None);
        assert_eq!(
            launch.cdi_dirs,
            Some(vec![std::path::PathBuf::from("/etc/cdi")])
        );
    }

    #[tokio::test]
    async fn exec_container_rejects_bad_inputs_without_spawn() {
        // Hermetic: no registry traffic (config defaults auto_pull on).
        let mut hermetic = RunnerConfig::default();
        hermetic.sandbox.container.auto_pull = false;
        let agent = CliAgentTools::new(hermetic);
        // Malformed volume spec.
        let mut bad_volumes = container_request();
        bad_volumes.volumes = vec![":::".to_string()];
        let err = agent.exec(bad_volumes).await.unwrap_err();
        assert_eq!(err.code, -32602);
        // Missing image and no configured default.
        let mut no_image = container_request();
        no_image.image = None;
        let err = agent.exec(no_image).await.unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("default_image"), "{}", err.message);
        // Bogus runtime override fails at the probe (internal: the
        // inputs parsed, the host lacks the binary).
        let mut config = RunnerConfig::default();
        config.sandbox.container.auto_pull = false;
        config.sandbox.container.runtime_path =
            Some(std::path::PathBuf::from("/nonexistent/oci-runtime"));
        let agent = CliAgentTools::new(config);
        let err = agent.exec(container_request()).await.unwrap_err();
        assert_eq!(err.code, -32603);
        assert!(
            err.message.contains("not a runnable binary"),
            "{}",
            err.message
        );
    }

    #[test]
    fn container_host_env_allowlist_drops_secrets() {
        // Explicit slice, no process-env races: secrets must not pass
        // the filter while the baseline and request env do.
        let host = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("HOME".to_string(), "/home/u".to_string()),
            ("GITHUB_TOKEN".to_string(), "gh-secret".to_string()),
            ("RUNNER_SESSION".to_string(), "sess-secret".to_string()),
            (
                "AWS_SECRET_ACCESS_KEY".to_string(),
                "aws-secret".to_string(),
            ),
            ("OIDC_TOKEN".to_string(), "oidc-secret".to_string()),
        ];
        let mut env = filter_container_host_env(host.into_iter());
        for (key, value) in [
            ("CUSTOM".to_string(), "yes".to_string()),
            ("PATH".to_string(), "/custom/bin".to_string()),
        ] {
            env.insert(key, value);
        }
        assert_eq!(env.get("PATH").map(String::as_str), Some("/custom/bin"));
        assert_eq!(env.get("HOME").map(String::as_str), Some("/home/u"));
        assert_eq!(env.get("CUSTOM").map(String::as_str), Some("yes"));
        for secret in [
            "GITHUB_TOKEN",
            "RUNNER_SESSION",
            "AWS_SECRET_ACCESS_KEY",
            "OIDC_TOKEN",
        ] {
            assert!(
                !env.contains_key(secret),
                "{secret} leaked into container env"
            );
        }
    }

    #[test]
    fn container_env_rejects_linker_and_shell_hooks() {
        for key in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "BASH_ENV",
        ] {
            let err = validate_agent_env(&[(key.to_string(), "/tmp/x".to_string())]).unwrap_err();
            assert_eq!(err.code, -32602, "{key}");
        }
        assert!(validate_agent_env(&[("PATH".to_string(), "/bin".to_string())]).is_ok());
    }

    #[tokio::test]
    async fn exec_process_rejects_injection_env_without_spawn() {
        let agent = CliAgentTools::new(RunnerConfig::default());
        let request = ExecRequest {
            command: vec!["true".to_string()],
            timeout_secs: 5,
            env: vec![("LD_LIBRARY_PATH".to_string(), "/tmp/evil".to_string())],
            driver: "process".to_string(),
            image: None,
            no_network: false,
            volumes: vec![],
            gpus: vec![],
            kvm: false,
            strict_devices: false,
            selection_policy: None,
            gpu_sku: None,
            gpu_count: None,
        };
        let err = agent.exec(request).await.unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("LD_LIBRARY_PATH"), "{}", err.message);
    }

    #[tokio::test]
    async fn exec_container_rejects_injection_env_without_spawn() {
        let mut hermetic = RunnerConfig::default();
        hermetic.sandbox.container.auto_pull = false;
        let agent = CliAgentTools::new(hermetic);
        let mut request = container_request();
        request.env = vec![("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string())];
        let err = agent.exec(request).await.unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("LD_PRELOAD"), "{}", err.message);
    }

    #[test]
    fn container_volumes_reject_sensitive_host_paths() {
        use runner_sandbox::oci::parse_volume_spec;
        for source in [
            "/",
            "/etc",
            "/etc/hostname",
            "/proc/self",
            "/var/run/docker.sock",
            "/tmp/x/../../etc",
            "/../etc",
            "/home/u/.ssh",
            "/home/u/.aws/credentials",
            "/home/u/.runner",
            "/home/u/.config/runner",
        ] {
            let volume = parse_volume_spec(&format!("{source}:/data")).unwrap();
            let err = validate_agent_volume(&volume).unwrap_err();
            assert_eq!(err.code, -32602, "{source}");
        }
        // Ordinary temp/workspace paths (and plain relative sources)
        // stay mountable.
        for source in ["/tmp/work", "/tmp/work/data", "data/work"] {
            let volume = parse_volume_spec(&format!("{source}:/data")).unwrap();
            assert!(validate_agent_volume(&volume).is_ok(), "{source}");
        }
    }

    #[tokio::test]
    async fn exec_container_rejects_hostile_mount_without_spawn() {
        let mut hermetic = RunnerConfig::default();
        hermetic.sandbox.container.auto_pull = false;
        let agent = CliAgentTools::new(hermetic);
        let mut request = container_request();
        request.volumes = vec!["/tmp/x/../../etc:/data".to_string()];
        let err = agent.exec(request).await.unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(
            err.message.contains("rejected container mount source"),
            "{}",
            err.message
        );
    }

    fn machine_config_at(dir: &std::path::Path) -> RunnerConfig {
        let mut config = RunnerConfig::default();
        config.sandbox.machines.dir = Some(dir.to_path_buf());
        config
    }

    fn create_args(name: &str) -> runner_core::mcp::tools::MachineCreateArgs {
        runner_core::mcp::tools::MachineCreateArgs {
            name: name.to_string(),
            backend: Some("process".to_string()),
            profile: None,
            agent: None,
            root: None,
            gpu_count: None,
            gpu_sku: None,
            vcpus: None,
            mem_mib: None,
            services: None,
        }
    }

    #[tokio::test]
    async fn machine_create_fork_control_roundtrip() {
        let dir = runner_core::test_support::TempDir::new("agent-mach").unwrap();
        let agent = CliAgentTools::new(machine_config_at(dir.path()));
        let created = agent.machine_create(&create_args("dev")).await.unwrap();
        assert_eq!(created["name"], "dev");
        assert_eq!(created["backend"], "process");
        assert_eq!(created["state"], "created");

        let forked = agent
            .machine_fork(&runner_core::mcp::tools::MachineForkArgs {
                parent: "dev".to_string(),
                fork_name: "dev2".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(forked["name"], "dev2");
        assert_eq!(forked["parent_machine"], "dev");
        assert_eq!(forked["fork_generation"], 1);

        let control =
            |action: &str, name: Option<&str>| runner_core::mcp::tools::MachineControlArgs {
                action: action.to_string(),
                name: name.map(str::to_string),
            };
        let listed = agent.machine_control(&control("list", None)).await.unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 2);
        let started = agent
            .machine_control(&control("start", Some("dev")))
            .await
            .unwrap();
        assert_eq!(started["state"], "running");
        let inspected = agent
            .machine_control(&control("inspect", Some("dev")))
            .await
            .unwrap();
        assert_eq!(inspected["state"], "running");
        // Illegal transition (pause a created machine) fails closed.
        let err = agent
            .machine_control(&control("pause", Some("dev2")))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32602);
        // Unknown machine fails as an internal store error.
        let err = agent
            .machine_control(&control("inspect", Some("ghost")))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32603);
        let removed = agent
            .machine_control(&control("rm", Some("dev2")))
            .await
            .unwrap();
        assert_eq!(removed["removed"], "dev2");
    }

    #[tokio::test]
    async fn machine_create_rejects_bad_options() {
        let dir = runner_core::test_support::TempDir::new("agent-mach-bad").unwrap();
        let agent = CliAgentTools::new(machine_config_at(dir.path()));
        let mut bad_backend = create_args("a");
        bad_backend.backend = Some("kvm".to_string());
        let err = agent.machine_create(&bad_backend).await.unwrap_err();
        assert_eq!(err.code, -32602);
        let mut gpu_no_device = create_args("b");
        gpu_no_device.profile = Some("cuda-dev".to_string());
        let err = agent.machine_create(&gpu_no_device).await.unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("gpu_count"), "{}", err.message);
        let mut bad_agent = create_args("c");
        bad_agent.agent = Some("clippy".to_string());
        let err = agent.machine_create(&bad_agent).await.unwrap_err();
        assert_eq!(err.code, -32602);
    }

    #[tokio::test]
    async fn machine_exec_refusals_without_spawn() {
        let dir = runner_core::test_support::TempDir::new("agent-mach-exec").unwrap();
        let agent = CliAgentTools::new(machine_config_at(dir.path()));
        let mut microvm = create_args("vm");
        microvm.backend = Some("microvm".to_string());
        agent.machine_create(&microvm).await.unwrap();
        agent.machine_create(&create_args("proc")).await.unwrap();
        let exec = |name: &str, command: Vec<String>, cwd: Option<String>| {
            runner_core::mcp::tools::MachineExecArgs {
                name: name.to_string(),
                command,
                timeout_secs: Some(30),
                cwd,
            }
        };
        let control =
            |action: &str, name: Option<&str>| runner_core::mcp::tools::MachineControlArgs {
                action: action.to_string(),
                name: name.map(str::to_string),
            };
        // Created microvm is unrunning: fail closed.
        let err = agent
            .machine_exec(&exec("vm", vec!["echo".to_string()], None))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("need running"), "{}", err.message);
        // Running microvm without a supervisor socket: actionable
        // offline diagnostic, never a faked success.
        agent
            .machine_control(&control("start", Some("vm")))
            .await
            .unwrap();
        let err = agent
            .machine_exec(&exec("vm", vec!["echo".to_string()], None))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("offline"), "{}", err.message);
        // Stopped microvm is unrunning again.
        agent
            .machine_control(&control("stop", Some("vm")))
            .await
            .unwrap();
        let err = agent
            .machine_exec(&exec("vm", vec!["echo".to_string()], None))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("need running"), "{}", err.message);
        // Cwd escape fails closed before any spawn.
        let err = agent
            .machine_exec(&exec(
                "proc",
                vec!["echo".to_string()],
                Some("../../..".to_string()),
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32602);
        // Unknown machine fails as an internal store error.
        let err = agent
            .machine_exec(&exec("ghost", vec!["echo".to_string()], None))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32603);
    }

    // Linux-only: the Linux sandbox keeps /tmp visible, while
    // macOS Seatbelt may hide the TempDir shim (capture itself is
    // execute_captured's tested territory on every host).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn machine_exec_captures_shim_output() {
        let dir = runner_core::test_support::TempDir::new("agent-mach-shim").unwrap();
        let shim = dir.path().join("probe.sh");
        std::fs::write(
            &shim,
            "#!/bin/sh\necho \"cwd=$RUNNER_MACHINE_CWD\"\nexit 7\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let agent = CliAgentTools::new(machine_config_at(dir.path()));
        agent.machine_create(&create_args("proc")).await.unwrap();
        let out = agent
            .machine_exec(&runner_core::mcp::tools::MachineExecArgs {
                name: "proc".to_string(),
                command: vec![shim.display().to_string()],
                timeout_secs: Some(30),
                cwd: None,
            })
            .await
            .unwrap();
        assert_eq!(out["code"], 7);
        assert!(out["stdout"].as_str().unwrap().contains("cwd="), "{out}");
        assert_eq!(out["timeout"], false);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_container_captures_shim_output() {
        let dir = runner_core::test_support::TempDir::new("agent-ctr").unwrap();
        let shim = dir.path().join("echo-rt");
        std::fs::write(&shim, "#!/bin/sh\necho OUT; echo ERR >&2; exit 3\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = RunnerConfig::default();
        config.sandbox.container.auto_pull = false;
        config.sandbox.container.runtime_path = Some(shim);
        let agent = CliAgentTools::new(config);
        let out = agent.exec(container_request()).await.unwrap();
        assert_eq!(out["code"], 3);
        assert_eq!(out["stdout"], "OUT\n");
        assert_eq!(out["stderr"], "ERR\n");
        assert_eq!(out["timeout"], false);
        assert!(out["elapsed_secs"].as_f64().unwrap() >= 0.0);
    }
}

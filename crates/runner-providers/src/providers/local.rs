//! Local provider: direct sandboxed command execution (`runner exec`).
//!
//! Runs any command under the zero-freeze governor: unprivileged user +
//! mount + PID namespaces with a tmpfs workspace when the kernel allows
//! it (plain spawn with cgroup governance otherwise), slice attachment,
//! live PSI weight control, and real-time output streaming.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command as TokioCommand;

use super::{JobPayload, ProviderAdapter, ProviderJob};
use runner_core::governor::cgroup::CgroupSlice;
#[cfg(unix)]
use runner_core::governor::psi::PsiPoller;
use runner_sandbox::mounts::{can_sandbox, sanitize_job_id, Workspace};

/// Refuse commands carrying a literal blocked egress IP in any argument.
/// (Full packet-level enforcement is the nftables ruleset in
/// `src/sandbox/network.rs`, applied by privileged hosts.)
fn egress_filtering_enabled() -> bool {
    runner_core::config::RunnerConfig::load_or_default()
        .security
        .network_egress_filtering
}

/// Absolute path of an existing file, without a Windows `\\?\` prefix.
/// `FwpmGetAppIdFromFileName0` expects a normal Win32 path, so this
/// never calls `std::fs::canonicalize`.
fn absolute_existing_file(path: &Path) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::path::absolute(path).ok()?
    };
    let text = absolute.to_str()?;
    if text.starts_with(r"\\?\") {
        return None;
    }
    Some(text.to_string())
}

#[cfg(windows)]
fn windows_path_extensions() -> Vec<String> {
    let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    raw.split(';')
        .map(str::trim)
        .filter(|ext| !ext.is_empty())
        .map(|ext| {
            if ext.starts_with('.') {
                ext.to_string()
            } else {
                format!(".{ext}")
            }
        })
        .collect()
}

/// Resolve `program` to an existing executable path for WFP app-id
/// scoping. Returns `None` when the command cannot be found; never
/// fabricates a path.
fn resolve_exec_app_path(program: &str) -> Option<String> {
    if program.is_empty() {
        return None;
    }
    if let Some(path) = absolute_existing_file(Path::new(program)) {
        return Some(path);
    }
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let extensions = windows_path_extensions();
    for dir in std::env::split_paths(&path_var) {
        let bare: PathBuf = dir.join(program);
        if let Some(path) = absolute_existing_file(&bare) {
            return Some(path);
        }
        #[cfg(windows)]
        for ext in &extensions {
            let candidate = dir.join(format!("{program}{ext}"));
            if let Some(path) = absolute_existing_file(&candidate) {
                return Some(path);
            }
        }
    }
    None
}

/// Hold the host egress guard for one local exec. Strict and MCP
/// callers pass `require_live` so canary mode cannot stand in for
/// kernel enforcement. The guard is scoped to `program` when that
/// executable can be resolved, so Windows WFP rules do not block the
/// coordinator's own loopback callbacks.
async fn acquire_exec_egress(
    program: &str,
    require_live: bool,
    sandboxed: bool,
) -> Result<Option<runner_sandbox::egress::EgressGuard>> {
    let filtering = egress_filtering_enabled();
    let app_path = resolve_exec_app_path(program);
    let guard = runner_sandbox::egress::EgressGuard::acquire_scoped(filtering, app_path.as_deref())
        .map_err(|e| anyhow::anyhow!(e))?;
    if require_live {
        runner_sandbox::egress::EgressGuard::require_live_enforcement(
            guard.as_ref(),
            filtering,
            sandboxed,
        )
        .map_err(|e| anyhow::anyhow!(e))?;
    }
    Ok(guard)
}

fn reject_blocked_ip_literals(command: &[String]) -> Result<()> {
    for arg in command {
        if let Ok(ip) = IpAddr::from_str(arg) {
            if runner_sandbox::network::is_blocked_egress(ip) {
                anyhow::bail!("refusing to run with blocked egress IP literal: {arg}");
            }
        }
    }
    Ok(())
}

/// Unique job id per execution: concurrent calls must never share a
/// workspace directory (one call's scrub-on-drop would remove another's
/// child working directory mid-spawn).
fn next_job_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "exec-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// Drive slice weights from live PSI until cancelled (250ms cadence).
#[cfg(unix)]
async fn govern_slice_while_running(slice: CgroupSlice) {
    let poller = PsiPoller::spawn();
    let mut rx = poller.subscribe();
    loop {
        tokio::select! {
            _ = rx.changed() => {
                let snapshot = *rx.borrow_and_update();
                let weight = runner_core::governor::cgroup::weight_for_cpu_psi(
                    snapshot.cpu_some_avg10(),
                );
                // Best-effort: unprivileged runs simply cannot write the slice.
                let _ = slice.set_weight(weight);
            }
        }
    }
}

/// No governor on Windows: log once and pend until the caller aborts
/// the task (same lifecycle contract as the unix loop).
#[cfg(windows)]
async fn govern_slice_while_running(_slice: CgroupSlice) {
    eprintln!("governor disabled: Windows Tier-3 mode");
    std::future::pending::<()>().await;
}

/// Execute a command under zero-freeze governance, returning its exit code.
///
/// Sandboxing: tmpfs user namespace when available (unless `no_sandbox`);
/// otherwise direct spawn still governed by the cgroup slice + PSI loop.
/// Stdout/stderr stream to the terminal in real time. Timeout kills the
/// child and returns an error (never a freeze). `strict` fails closed
/// instead of running unsandboxed.
pub async fn execute_local_sandboxed(
    command: &[String],
    no_sandbox: bool,
    timeout: Duration,
    strict: bool,
) -> Result<i32> {
    execute_local_sandboxed_with_env(command, &[], no_sandbox, timeout, strict).await
}

/// Resolve normalized device-selection overrides into child
/// GPU-visibility env: sense local caps, pick qualifying cards at
/// a 1 MB floor (any VRAM — callers state no requirement), and
/// export the placement env. Empty picks fail closed (no silent
/// full-GPU fallback). Shared by `runner exec` flags and the MCP
/// `exec_command` args so both spell selection identically.
pub fn resolve_device_env(
    policy: runner_core::mesh::peer::SelectionPolicy,
    gpu_sku: Option<&str>,
) -> Result<Vec<(String, String)>, String> {
    resolve_device_env_with_count(policy, gpu_sku, 1)
}

/// [`resolve_device_env`] pinning `count` cards (`--gpu-count` /
/// MCP `gpu_count`): fewer than `count` qualifying local cards
/// fails closed with the count named. `count == 0` is a caller
/// bug (CLI/MCP validate `>= 1` first) and fails closed too.
pub fn resolve_device_env_with_count(
    policy: runner_core::mesh::peer::SelectionPolicy,
    gpu_sku: Option<&str>,
    count: u32,
) -> Result<Vec<(String, String)>, String> {
    if count == 0 {
        return Err("gpu count must be at least 1".to_string());
    }
    let host = runner_core::governor::vram::detect_host_capabilities();
    let tokens = vec!["gpu".to_string()];
    let picks = host.pick_n_devices_with_policy(&tokens, 1, count, policy, gpu_sku);
    if picks.is_empty() {
        let want = gpu_sku.unwrap_or("any");
        if count == 1 {
            return Err(format!("no local GPU with sku '{want}' qualifies"));
        }
        return Err(format!("no {count} local GPUs with sku '{want}' qualify"));
    }
    Ok(host.placement_env(&picks))
}

/// [`execute_local_sandboxed`] with extra child env (e.g. GPU
/// visibility from device placement). Same sandboxing,
/// governance, inherited-stdio, and timeout-kill contract.
pub async fn execute_local_sandboxed_with_env(
    command: &[String],
    env: &[(String, String)],
    no_sandbox: bool,
    timeout: Duration,
    strict: bool,
) -> Result<i32> {
    if command.is_empty() {
        anyhow::bail!("no command to execute");
    }
    reject_blocked_ip_literals(command)?;
    let sandboxed = !no_sandbox && can_sandbox();
    if strict && !sandboxed {
        runner_sandbox::egress::log_isolation_attestation(
            "process",
            runner_sandbox::egress::Confinement::Unconfined,
            true,
            false,
        );
        anyhow::bail!("sandbox unavailable or disabled: --strict refuses unsandboxed execution");
    }
    let _egress_guard = acquire_exec_egress(&command[0], strict, sandboxed).await?;
    let egress_live = _egress_guard.as_ref().is_some_and(|guard| guard.is_live());
    runner_sandbox::egress::log_isolation_attestation(
        "process",
        runner_sandbox::egress::host_confinement(sandboxed),
        strict,
        egress_live,
    );
    if !sandboxed && !strict {
        eprintln!("runner: UNSANDBOXED: local exec is not confined");
    }

    // Workspace lifetime spans the run so Drop scrubs it after exit.
    let workspace =
        Workspace::create(&sanitize_job_id(&next_job_id())).context("workspace setup failed")?;

    let mut cmd = TokioCommand::new(&command[0]);
    cmd.args(&command[1..])
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    // Sandboxed runs chdir into the scratch workspace via pre_exec;
    // governed-direct runs inherit the caller's cwd so repo-relative
    // commands (`cargo test`, pre-commit hooks) resolve correctly.
    let filtering = egress_filtering_enabled();
    let spec = if sandboxed {
        let mut spec = workspace.sandbox_spec().map_err(|e| anyhow::anyhow!(e))?;
        spec.network_egress_filtering = filtering;
        let tmp = runner_sandbox::mounts::job_tmp_path(workspace.path());
        cmd.env("TMPDIR", &tmp);
        cmd.env("TMP", &tmp);
        cmd.env("TEMP", &tmp);
        Some(spec)
    } else {
        None
    };
    runner_core::governor::darwin::install_child_hook(
        &mut cmd,
        std::sync::Arc::new(runner_core::governor::darwin::DarwinQos),
        spec.map(|spec| move || runner_sandbox::mounts::sandbox_pre_exec(&spec, strict)),
    );

    let slice = CgroupSlice::system_default();
    let _ = slice.ensure();
    let governor = tokio::spawn(govern_slice_while_running(slice.clone()));

    let mut child = cmd.spawn().context("failed to spawn command")?;
    if let Some(pid) = child.id() {
        let _ = std::fs::write(slice.path().join("cgroup.procs"), pid.to_string());
    }
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => {
            governor.abort();
            return Err(e.into());
        }
        Err(_) => {
            child.kill().await.ok();
            governor.abort();
            anyhow::bail!("command timed out after {}s", timeout.as_secs());
        }
    };
    governor.abort();
    Ok(status.code().unwrap_or(1))
}

/// Captured command output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Minimal host keys a captured child may inherit after `env_clear`.
/// Caller env and the job private temp dir are applied afterwards.
fn captured_host_env_keys() -> &'static [&'static str] {
    #[cfg(unix)]
    {
        &["PATH", "HOME", "USER", "LANG"]
    }
    #[cfg(windows)]
    {
        &[
            "SystemRoot",
            "WINDIR",
            "ComSpec",
            "PATH",
            "PATHEXT",
            "TEMP",
            "TMP",
            "USERPROFILE",
        ]
    }
}

fn apply_captured_env(cmd: &mut TokioCommand, env: &[(String, String)]) {
    cmd.env_clear();
    for key in captured_host_env_keys() {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd.envs(env.iter().map(|(k, v)| (k, v)));
}

/// Execute with piped stdio + extra env, capturing output (used by
/// provider adapters that stream logs back, e.g. GitLab trace upload).
/// Same sandboxing, governance, and timeout-kill contract as
/// [`execute_local_sandboxed`].
pub async fn execute_captured(
    command: &[String],
    env: &[(String, String)],
    no_sandbox: bool,
    timeout: Duration,
) -> Result<ExecOutput> {
    execute_captured_with_strict(command, env, no_sandbox, false, timeout).await
}

/// MCP process exec: honor [`runner_core::config::is_strict`] and
/// refuse the command unless egress enforcement is live.
pub async fn execute_captured_for_agent(
    command: &[String],
    env: &[(String, String)],
    strict: bool,
    timeout: Duration,
) -> Result<ExecOutput> {
    execute_captured_with_policy(command, env, false, strict, true, timeout).await
}

/// [`execute_captured`] that refuses to spawn when `strict` is set and
/// the host cannot confine the process.
pub async fn execute_captured_with_strict(
    command: &[String],
    env: &[(String, String)],
    no_sandbox: bool,
    strict: bool,
    timeout: Duration,
) -> Result<ExecOutput> {
    execute_captured_with_policy(command, env, no_sandbox, strict, strict, timeout).await
}

async fn execute_captured_with_policy(
    command: &[String],
    env: &[(String, String)],
    no_sandbox: bool,
    strict: bool,
    require_live: bool,
    timeout: Duration,
) -> Result<ExecOutput> {
    if command.is_empty() {
        anyhow::bail!("no command to execute");
    }
    reject_blocked_ip_literals(command)?;
    let sandboxed = !no_sandbox && can_sandbox();
    if strict && !sandboxed {
        runner_sandbox::egress::log_isolation_attestation(
            "process",
            runner_sandbox::egress::Confinement::Unconfined,
            true,
            false,
        );
        anyhow::bail!(
            "UNSANDBOXED: strict remote execution refused (sandbox unavailable or disabled)"
        );
    }
    let _egress_guard = acquire_exec_egress(&command[0], require_live, sandboxed).await?;
    let egress_live = _egress_guard.as_ref().is_some_and(|guard| guard.is_live());
    runner_sandbox::egress::log_isolation_attestation(
        "process",
        runner_sandbox::egress::host_confinement(sandboxed),
        strict,
        egress_live,
    );

    let workspace =
        Workspace::create(&sanitize_job_id(&next_job_id())).context("workspace setup failed")?;

    let mut cmd = TokioCommand::new(&command[0]);
    apply_captured_env(&mut cmd, env);
    cmd.args(&command[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let filtering = egress_filtering_enabled();
    let spec = if sandboxed {
        let mut spec = workspace.sandbox_spec().map_err(|e| anyhow::anyhow!(e))?;
        spec.network_egress_filtering = filtering;
        let tmp = runner_sandbox::mounts::job_tmp_path(workspace.path());
        cmd.env("TMPDIR", &tmp);
        cmd.env("TMP", &tmp);
        cmd.env("TEMP", &tmp);
        Some(spec)
    } else {
        cmd.current_dir(workspace.path());
        None
    };
    runner_core::governor::darwin::install_child_hook(
        &mut cmd,
        std::sync::Arc::new(runner_core::governor::darwin::DarwinQos),
        spec.map(|spec| move || runner_sandbox::mounts::sandbox_pre_exec(&spec, strict)),
    );

    let slice = CgroupSlice::system_default();
    let _ = slice.ensure();
    let governor = tokio::spawn(govern_slice_while_running(slice.clone()));

    let mut child = cmd.spawn().context("failed to spawn command")?;
    if let Some(pid) = child.id() {
        let _ = std::fs::write(slice.path().join("cgroup.procs"), pid.to_string());
    }
    // Drain pipes on background tasks so output larger than the pipe buffer
    // never deadlocks the child; `child` stays owned here for timeout kill.
    // Each stream is capped: runaway output evicts the oldest bytes instead
    // of growing daemon RAM without bound.
    let mut stdout_pipe = child.stdout.take().context("stdout pipe missing")?;
    let mut stderr_pipe = child.stderr.take().context("stderr pipe missing")?;
    let out_task = tokio::spawn(async move { drain_reader(&mut stdout_pipe).await });
    let err_task = tokio::spawn(async move { drain_reader(&mut stderr_pipe).await });
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => {
            governor.abort();
            out_task.abort();
            err_task.abort();
            return Err(e.into());
        }
        Err(_) => {
            child.kill().await.ok();
            governor.abort();
            out_task.abort();
            err_task.abort();
            anyhow::bail!("command timed out after {}s", timeout.as_secs());
        }
    };
    governor.abort();
    let stdout = out_task
        .await
        .context("stdout drain failed")?
        .context("stdout read failed")?;
    let stderr = err_task
        .await
        .context("stderr drain failed")?
        .context("stderr read failed")?;
    Ok(ExecOutput {
        code: status.code().unwrap_or(1),
        stdout,
        stderr,
    })
}

/// Per-stream capture cap: 10 MiB retained, oldest bytes evicted first.
pub const CAPTURE_CAP_BYTES: usize = 10 * 1024 * 1024;

/// Drain a reader to EOF into a bounded ring (tail wins on overflow).
async fn drain_reader<R>(reader: &mut R) -> std::io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use runner_telemetry::RingBuffer;
    use tokio::io::AsyncReadExt;

    let mut ring = RingBuffer::new(CAPTURE_CAP_BYTES);
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        ring.push_bytes(&chunk[..n]);
    }
    Ok(ring.contents())
}

/// Direct-execution provider (drives `runner exec`; no remote queue).
pub struct LocalProvider {
    enabled: bool,
}

impl LocalProvider {
    pub fn new() -> Self {
        Self { enabled: true }
    }
}

impl Default for LocalProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl ProviderAdapter for LocalProvider {
    fn name(&self) -> &'static str {
        "local"
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }

    async fn poll_pending_jobs(&self) -> Result<Vec<ProviderJob>> {
        // Local execution is push-based (`runner exec`); nothing to poll.
        Ok(Vec::new())
    }

    async fn claim_job(&self, _job_id: &str) -> Result<JobPayload> {
        anyhow::bail!("local jobs execute directly via `runner exec`; nothing to claim")
    }

    async fn complete_job(&self, _job_id: &str, _success: bool) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_private_ip_literals() {
        let err = execute_local_sandboxed(
            &["ping".to_string(), "10.0.0.5".to_string()],
            true,
            Duration::from_secs(5),
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("blocked egress"), "{err:#}");
    }

    #[tokio::test]
    async fn captured_exec_keeps_path_and_drops_parent_secrets() {
        #[cfg(unix)]
        let command = [
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf 'PATH=%s\\nSECRET=%s\\nCALLER=%s\\n' \"$PATH\" \"${CARGO_PKG_NAME-}\" \"${BATCH_A_CALLER-}\"".to_string(),
        ];
        #[cfg(windows)]
        let command = [
            "cmd".to_string(),
            "/C".to_string(),
            "echo PATH=%PATH%& if defined CARGO_PKG_NAME (echo SECRET=leak) else (echo SECRET=)& if defined BATCH_A_CALLER (echo CALLER=%BATCH_A_CALLER%) else (echo CALLER=)".to_string(),
        ];
        let out = execute_captured(
            &command,
            &[("BATCH_A_CALLER".to_string(), "yes".to_string())],
            true,
            Duration::from_secs(5),
        )
        .await
        .expect("captured exec");
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.code,
            0,
            "{text} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.lines()
                .any(|line| line.starts_with("PATH=") && line.len() > 5),
            "{text}"
        );
        assert!(
            text.contains("SECRET=\n") || text.contains("SECRET=\r\n"),
            "{text}"
        );
        assert!(text.contains("CALLER=yes"), "{text}");
        assert!(
            !text.contains("SECRET=leak") && !text.contains("runner-providers"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn strict_capture_refuses_unsandboxed_execution_before_spawn() {
        let err = execute_captured_with_strict(
            &["true".to_string()],
            &[],
            true,
            true,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("UNSANDBOXED"), "{text}");
    }

    #[test]
    fn literal_scan_ignores_hostnames() {
        assert!(reject_blocked_ip_literals(&[
            "curl".to_string(),
            "https://example.com".to_string()
        ])
        .is_ok());
    }

    #[test]
    fn resolve_exec_app_path_rejects_empty_and_missing() {
        assert_eq!(resolve_exec_app_path(""), None);
        assert_eq!(resolve_exec_app_path("runner-no-such-exec-xyz"), None);
    }

    #[test]
    fn resolve_exec_app_path_finds_platform_shell() {
        #[cfg(unix)]
        let name = "sh";
        #[cfg(windows)]
        let name = "cmd";
        let resolved = resolve_exec_app_path(name).expect("platform executable");
        assert!(Path::new(&resolved).is_file(), "{resolved}");
        assert!(Path::new(&resolved).is_absolute(), "{resolved}");
        assert!(!resolved.starts_with(r"\\?\"), "{resolved}");
    }

    #[test]
    fn resolve_exec_app_path_accepts_explicit_temp_file() {
        let dir = runner_core::test_support::TempDir::new("exec-app").unwrap();
        let file = dir.path().join("tool.bin");
        std::fs::write(&file, b"tool").unwrap();
        let resolved =
            resolve_exec_app_path(file.to_str().expect("utf-8 temp path")).expect("temp file");
        assert!(Path::new(&resolved).is_file(), "{resolved}");
        assert!(Path::new(&resolved).is_absolute(), "{resolved}");
        assert!(!resolved.starts_with(r"\\?\"), "{resolved}");
    }
}

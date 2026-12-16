//! Local daemon API: Unix domain sockets on unix, named pipes on Windows.
//!
//! Listens on [`SOCK_PATH`] (`/run/runner.sock`), falling back to
//! `~/.runner/runner.sock` when unprivileged; on Windows it listens on
//! `PIPE_NAME`. Unix sockets are created with `0600` owner-only
//! permissions. Requests are newline-delimited JSON-RPC either way:
//! `ping` (liveness), `status` (host telemetry), `peers`, `join`,
//! `snapshot` (daemon state for `runner top`), and `poll_now` (wake the
//! coordinator for instant dispatch), plus `machine_list`,
//! `machine_fork`, and `machine_control` for named sandbox machines.

use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(windows)]
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(windows)]
use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

use crate::governor::supervisor::SharedState;

/// Open the daemon's machine store from seeded `[sandbox.machines]`
/// settings. Refuses disabled or invalid configs fail-closed.
fn open_daemon_machine_store(
    machines: &crate::config::SandboxMachinesConfig,
) -> Result<crate::fs::machine::MachineStore, String> {
    if !machines.enabled {
        return Err("sandbox.machines is disabled".to_string());
    }
    machines.validate()?;
    let root = crate::fs::machine::resolve_machine_dir(machines.dir.as_deref());
    crate::fs::machine::MachineStore::open(root, machines.max_machines, machines.max_fork_depth)
}

/// Daemon-side fork: preflight, hydrate an independent workspace
/// (+ container bundle when present), and commit atomically with
/// staging rollback on any failure. Mirrors the process/container
/// path of the sandbox runtime fork; microvm parents fail closed
/// (live snapshot fork needs the caller-side runtime).
fn daemon_fork_machine(
    machines: &crate::config::SandboxMachinesConfig,
    parent: &str,
    fork_name: &str,
) -> Result<crate::fs::machine::MachineRecord, (i32, String)> {
    use crate::fs::machine::{MachineBackend, MACHINE_BUNDLE_SUBDIR, MACHINE_WORKSPACE_SUBDIR};

    let store = open_daemon_machine_store(machines).map_err(|e| (-32603, e))?;
    let parent_record = store
        .validate_fork_plan(parent, fork_name)
        .map_err(|e| (-32602, e))?;
    if parent_record.backend == MachineBackend::Microvm {
        return Err((
            -32603,
            format!(
                "machine {parent:?} uses the microvm backend: live fork needs the local runtime (use `runner machine fork`)"
            ),
        ));
    }
    let staging = store
        .root()
        .join(format!(".staging-{fork_name}-{}", std::process::id()));
    if staging.exists() {
        std::fs::remove_dir_all(&staging)
            .map_err(|e| (-32603, format!("clear stale fork staging: {e}")))?;
    }
    std::fs::create_dir_all(&staging).map_err(|e| (-32603, format!("create fork staging: {e}")))?;
    let staged = (|| -> Result<(), String> {
        store.hydrate_fork_workspace(parent, &staging.join(MACHINE_WORKSPACE_SUBDIR))?;
        if parent_record.backend == MachineBackend::Container {
            let src = store.root().join(parent).join(MACHINE_BUNDLE_SUBDIR);
            if src.is_dir() {
                crate::fs::cow::cow_clone_tree(&src, &staging.join(MACHINE_BUNDLE_SUBDIR))
                    .map_err(|e| format!("fork container bundle: {e}"))?;
            }
        }
        Ok(())
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_dir_all(&staging);
        return Err((-32603, e));
    }
    match store.commit_fork(&staging, fork_name, parent) {
        Ok(record) => Ok(record),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            Err((-32603, e))
        }
    }
}

/// Daemon-side lifecycle control: validated name + action, then a
/// checked state transition or slot removal.
fn daemon_control_machine(
    machines: &crate::config::SandboxMachinesConfig,
    name: &str,
    action: &str,
) -> Result<Option<crate::fs::machine::MachineRecord>, (i32, String)> {
    use crate::fs::machine::{
        check_control_transition, parse_control_action, validate_machine_name, MachineControlAction,
    };

    validate_machine_name(name).map_err(|e| (-32602, e))?;
    let action = parse_control_action(action).map_err(|e| (-32602, e))?;
    let store = open_daemon_machine_store(machines).map_err(|e| (-32603, e))?;
    if action == MachineControlAction::Remove {
        store.remove_machine(name).map_err(|e| (-32603, e))?;
        return Ok(None);
    }
    let record = store.load_machine(name).map_err(|e| (-32603, e))?;
    let target = check_control_transition(record.state, action).map_err(|e| (-32602, e))?;
    let updated = store.update_state(name, target).map_err(|e| (-32603, e))?;
    Ok(Some(updated))
}

/// Privileged supervisor socket path.
pub const SOCK_PATH: &str = "/run/runner.sock";

/// Unprivileged fallback socket path.
pub fn fallback_sock_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".runner").join("runner.sock"))
}

/// Pick the privileged path when its parent is writable, else the fallback.
/// `RUNNER_SOCK` overrides everything (tests pin a hermetic path so
/// they never dial a live production daemon).
#[cfg(not(windows))]
pub fn resolve_sock_path() -> PathBuf {
    if let Some(path) = sock_override() {
        return path;
    }
    let primary = PathBuf::from(SOCK_PATH);
    if let Some(parent) = primary.parent() {
        // Writable probe: the daemon must be able to create the socket file.
        let probe = parent.join(".runner-write-probe");
        if std::fs::create_dir_all(parent).is_ok() && std::fs::write(&probe, b"").is_ok() {
            let _ = std::fs::remove_file(&probe);
            return primary;
        }
    }
    fallback_sock_path().unwrap_or(primary)
}

/// Well-known production pipe. Callers pass paths through
/// [`pipe_name_for`], so TempDir-based tests derive unique names.
#[cfg(windows)]
pub const PIPE_NAME: &str = r"\\.\pipe\runner-ipc";

/// Windows pipe endpoint: literal `\\.\pipe\` paths pass through;
/// anything else (test TempDirs) derives a unique name, so parallel
/// tests never collide on one pipe.
#[cfg(windows)]
pub fn resolve_sock_path() -> PathBuf {
    if let Some(path) = sock_override() {
        return path;
    }
    PathBuf::from(PIPE_NAME)
}

/// Explicit socket override from the environment (blank values
/// ignored, so empty exports can't strand the client).
fn sock_override() -> Option<PathBuf> {
    let path = std::env::var("RUNNER_SOCK").ok()?;
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

/// Map a socket path to its Windows pipe name (see [`resolve_sock_path`]).
#[cfg(windows)]
pub fn pipe_name_for(path: &Path) -> String {
    let text = path.to_string_lossy();
    if text.starts_with(r"\\.\pipe\") {
        return text.into_owned();
    }
    let stem: String = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    // Suffix with an FNV-1a hash of the FULL path: parallel tests
    // routinely share the `runner.sock` stem from different TempDirs,
    // and a stem-only name would put two servers on one pipe (one
    // bind fails with access-denied, or clients land on the wrong
    // server). FNV is deterministic across processes (unlike
    // SipHash), so out-of-process daemon/CLI pairs keep agreeing.
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in text.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!(r"\\.\pipe\runner-test-{stem}-{hash:016x}")
}

/// Handle one IPC request value.
pub async fn handle_ipc_request(value: Value, state: &SharedState) -> Value {
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    match method {
        "ping" => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": "pong" }),
        "status" => {
            let guard = state.read().await;
            serde_json::json!({
                "jsonrpc": "2.0", "id": id,
                "result": crate::status::status_report_with_state(&guard),
            })
        }
        "peers" => {
            let guard = state.read().await;
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "wan_peers": guard.peers(),
                "cloud_nodes": guard.cloud_nodes(),
                "drained_nodes": guard.drained_nodes(),
            } })
        }
        "snapshot" => {
            let guard = state.read().await;
            let cas_op = guard
                .cache_store()
                .map(|store| store.cas_histogram())
                .unwrap_or_default();
            let hist = |sample: crate::latency::LatencyHistogram| {
                serde_json::json!({
                    "buckets": sample.buckets,
                    "count": sample.count,
                    "sum_secs": sample.sum_secs,
                })
            };
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "weight": guard.last_weight,
                "slots": guard.last_slots,
                "in_flight": guard.in_flight(),
                "jobs": guard.in_flight_jobs(),
                "queue_depth": guard.queue_depth(),
                "wan_peers": guard.peers(),
                "cloud_nodes": guard.cloud_nodes(),
                "drained_nodes": guard.drained_nodes(),
                "afk_boosted": guard.afk.boosted(),
                "afk_mode": guard.afk_mode.name(),
                "selection_policy": guard.selection_policy.name(),
                "gpu_devices": crate::status::gpu_device_statuses(),
                "psi_warn": guard.psi_warn,
                "psi_crit": guard.psi_crit,
                "metrics": {
                    "jobs_completed": guard.jobs_completed(),
                    "jobs_failed": guard.jobs_failed(),
                    "governor_vram_bytes": guard.governor_vram_bytes(),
                    "queue_wait": hist(guard.queue_wait()),
                    "sandbox_start": hist(guard.sandbox_start()),
                    "cas_op": hist(cas_op),
                },
            } })
        }
        "poll_now" => {
            state.read().await.wakeup().notify_waiters();
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": { "notified": true } })
        }
        "cloud_list" => {
            let guard = state.read().await;
            let pool = guard.cloud_pool();
            let tracked = pool.as_ref().is_some_and(|p| p.spend_tracked());
            let (spend_usd, spend_error) = match pool.as_ref().map(|p| p.month_spend()) {
                Some(Ok(usd)) => (usd, None),
                Some(Err(e)) => {
                    eprintln!("runner: spend ledger unreadable ({e})");
                    (0.0, Some(e))
                }
                None => (0.0, None),
            };
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "nodes": guard.cloud_nodes(),
                "providers": {
                    "digitalocean": pool.as_ref().is_some_and(|p| p.has_provider("digitalocean")),
                    "render": pool.as_ref().is_some_and(|p| p.has_provider("render")),
                    "hetzner": pool.as_ref().is_some_and(|p| p.has_provider("hetzner")),
                    "aws": pool.as_ref().is_some_and(|p| p.has_provider("aws")),
                    "gcp": pool.as_ref().is_some_and(|p| p.has_provider("gcp")),
                    "azure": pool.as_ref().is_some_and(|p| p.has_provider("azure")),
                    "webhook": pool.as_ref().is_some_and(|p| p.has_provider("webhook")),
                },
                "max_monthly_spend_usd": guard.cloud_spend_cap(),
                "spend_usd": spend_usd,
                "spend_tracked": tracked,
                "spend_error": spend_error,
            } })
        }
        "cache_stats" => {
            let guard = state.read().await;
            match guard.cache_store() {
                Some(store) => {
                    let stats = store.stats();
                    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                        "entries": stats.entries,
                        "size_bytes": stats.size_bytes,
                        "hits": stats.hits,
                        "misses": stats.misses,
                        "hit_ratio": stats.hit_ratio,
                        "bytes_served": stats.bytes_served,
                        "bytes_uploaded": stats.bytes_uploaded,
                        "remote_hits": stats.remote_hits,
                        "remote_bytes_imported": stats.remote_bytes_imported,
                        "remote_bytes_served": stats.remote_bytes_served,
                        "cas_puts": stats.cas_puts,
                        "cas_gets": stats.cas_gets,
                    } })
                }
                None => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": "cache proxy not running" } }),
            }
        }
        "cache_clear" => {
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let all = params.get("all").and_then(Value::as_bool).unwrap_or(false);
            let older_than_days = params.get("older_than_days").and_then(Value::as_u64);
            if !all && older_than_days.is_none() {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": "all or older_than_days is required" } });
            }
            let guard = state.read().await;
            match guard.cache_store() {
                Some(store) => {
                    let days = if all { None } else { older_than_days };
                    let (removed, freed_bytes) = store.clear(days);
                    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                        "removed": removed,
                        "freed_bytes": freed_bytes,
                    } })
                }
                None => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": "cache proxy not running" } }),
            }
        }
        "cache_peers" => {
            let guard = state.read().await;
            match guard.cache_peer_snapshot() {
                Some(peers) => {
                    let rows: Vec<Value> = peers
                        .iter()
                        .map(|p| {
                            serde_json::json!({
                                "node_id": p.node_id,
                                "base_url": p.base_url,
                                "port": p.port,
                                "cache_enabled": p.cache_enabled,
                                "last_seen_secs": p.last_seen_secs,
                            })
                        })
                        .collect();
                    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                        "peers": rows,
                    } })
                }
                None => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": "cache proxy not running" } }),
            }
        }
        "cloud_terminate" => {
            let instance_id = value
                .get("params")
                .and_then(|p| p.get("instance_id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if instance_id.is_empty() {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": "instance_id must not be empty" } });
            }
            let (node, pool) = {
                let guard = state.read().await;
                (
                    guard
                        .cloud_nodes()
                        .into_iter()
                        .find(|n| n.id == instance_id),
                    guard.cloud_pool(),
                )
            };
            match (node, pool) {
                (None, _) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": format!("unknown instance: {instance_id}") } }),
                (_, None) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": "cloud bursting not configured" } }),
                (Some(node), Some(pool)) => match pool.terminate(&node).await {
                    Ok(cleanup) => {
                        state.write().await.remove_cloud_node(&instance_id);
                        serde_json::json!({ "jsonrpc": "2.0", "id": id,
                            "result": { "terminated": instance_id, "cleanup": cleanup } })
                    }
                    Err(e) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32603, "message": format!("terminate failed: {e}") } }),
                },
            }
        }
        "cloud_purge" => {
            let (nodes, pool) = {
                let guard = state.read().await;
                (guard.cloud_nodes(), guard.cloud_pool())
            };
            if nodes.is_empty() {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "result": { "purged": Vec::<String>::new(), "failed": Vec::<String>::new() } });
            }
            let Some(pool) = pool else {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": "cloud bursting not configured" } });
            };
            let mut purged = Vec::new();
            let mut failed = Vec::new();
            for node in &nodes {
                match pool.terminate(node).await {
                    Ok(_) => {
                        state.write().await.remove_cloud_node(&node.id);
                        purged.push(node.id.clone());
                    }
                    Err(e) => failed.push(format!("{}: {e}", node.id)),
                }
            }
            serde_json::json!({ "jsonrpc": "2.0", "id": id,
                "result": { "purged": purged, "failed": failed } })
        }
        "join" => {
            let record_value = value
                .get("params")
                .and_then(|p| p.get("record"))
                .cloned()
                .unwrap_or(Value::Null);
            let record: Result<crate::config::PeerRecord, _> = serde_json::from_value(record_value);
            match record {
                Ok(record) => {
                    state.write().await.add_peer(record.clone());
                    serde_json::json!({ "jsonrpc": "2.0", "id": id,
                        "result": { "joined": record.node_id } })
                }
                Err(e) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": format!("bad peer record: {e}") } }),
            }
        }
        "mesh_revoke" => {
            let node_id = value
                .get("params")
                .and_then(|p| p.get("node_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if node_id.trim().is_empty() {
                serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": "node_id must not be empty" } })
            } else {
                let removed = state.write().await.remove_peer(node_id);
                serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "result": { "revoked": node_id, "removed": removed } })
            }
        }
        "machine_list" => {
            let machines = state.read().await.machines_config().clone();
            match open_daemon_machine_store(&machines).and_then(|store| store.list_machines()) {
                Ok(records) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "result": { "machines": records } }),
                Err(e) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": e } }),
            }
        }
        "machine_fork" => {
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let parent = params.get("parent").and_then(Value::as_str).unwrap_or("");
            let fork_name = params
                .get("fork_name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let machines = state.read().await.machines_config().clone();
            match daemon_fork_machine(&machines, parent, fork_name) {
                Ok(record) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "result": { "machine": record } }),
                Err((code, message)) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": code, "message": message } }),
            }
        }
        "machine_control" => {
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let action = params.get("action").and_then(Value::as_str).unwrap_or("");
            let machines = state.read().await.machines_config().clone();
            match daemon_control_machine(&machines, name, action) {
                Ok(record) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "result": { "machine": record } }),
                Err((code, message)) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": code, "message": message } }),
            }
        }
        "throttle_set" => {
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let level = params
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let minutes = params
                .get("duration_minutes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let Some(weight) = throttle_weight_for_level(&level) else {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": "level must be warning|critical|high" } });
            };
            let duration =
                match crate::governor::supervisor::SupervisorState::throttle_duration(minutes) {
                    Ok(duration) => duration,
                    Err(message) => {
                        return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32602, "message": message } });
                    }
                };
            if let Err(message) =
                state
                    .write()
                    .await
                    .set_throttle(weight, duration, std::time::Instant::now())
            {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": message } });
            }
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "level": level,
                "cpu_weight": weight,
                "duration_minutes": minutes,
            } })
        }
        "reserve" => {
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let args: crate::mcp::tools::ReserveHostResourcesArgs =
                match serde_json::from_value(params) {
                    Ok(args) => args,
                    Err(e) => {
                        return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32602, "message": e.to_string() } })
                    }
                };
            let request = match crate::mcp::reservation::ReservationRequest::try_from(&args) {
                Ok(request) => request,
                Err(e) => {
                    return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": e } })
                }
            };
            let outcome = match crate::mcp::tools::reserve_on(state, &request).await {
                Ok(outcome) => outcome,
                Err(crate::mcp::reservation::ReserveError::Invalid(message)) => {
                    return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": message } })
                }
                Err(
                    full @ (crate::mcp::reservation::ReserveError::Full { .. }
                    | crate::mcp::reservation::ReserveError::Budget(_)),
                ) => {
                    return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": full.to_string() } })
                }
            };
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "reservation_id": outcome.reservation.id,
                "cores": outcome.reservation.cores,
                "ram_mb": outcome.reservation.ram_mb,
                "priority": outcome.reservation.priority,
                "duration_secs": request.duration_secs,
                "preempted": outcome.preempted,
                "reason": outcome.reservation.reason,
            } })
        }
        "release" => {
            let id_param = value
                .get("params")
                .and_then(|p| p.get("reservation_id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if id_param.trim().is_empty() {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": "reservation_id must not be empty" } });
            }
            let found = crate::mcp::tools::release_on(state, &id_param).await;
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "released": id_param,
                "found": found,
            } })
        }
        "drain" => {
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let node_id = params
                .get("node_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let reason = params
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if node_id.trim().is_empty() {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": "node_id must not be empty" } });
            }
            crate::mcp::tools::drain_on(state, node_id.clone(), reason).await;
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "node_id": node_id,
                "drained": true,
            } })
        }
        "undrain" => {
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let node_id = params
                .get("node_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if node_id.trim().is_empty() {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": "node_id must not be empty" } });
            }
            let undrained = state.write().await.undrain_node(&node_id);
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "node_id": node_id,
                "undrained": undrained,
            } })
        }
        "set_selection_policy" => {
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let policy = params.get("policy").and_then(Value::as_str).unwrap_or("");
            let parsed = match crate::mesh::peer::SelectionPolicy::parse(policy) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32602, "message": err } });
                }
            };
            state.write().await.set_selection_policy(parsed);
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "selection_policy": parsed.name(),
            } })
        }
        "cloud_capacity" => {
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let provider = params
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let max = params
                .get("max_instances")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32;
            let hours = params
                .get("duration_hours")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            if let Err(e) = crate::mcp::tools::validate_cloud_request(&provider, max, hours) {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": e } });
            }
            let (pool, cap) = {
                let guard = state.read().await;
                (guard.cloud_pool(), guard.cloud_spend_cap())
            };
            let Some(pool) = pool else {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                    "approved": false,
                    "reason": "cloud pool not initialized on the daemon",
                } });
            };
            match crate::mcp::tools::request_cloud_with(&pool, cap, state, &provider, max, hours)
                .await
            {
                Ok(v) => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": v }),
                Err(e) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": e } }),
            }
        }
        "ci_status" => {
            let v = crate::mcp::tools::ci_status_value(state).await;
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": v })
        }
        "fleet_topology" => {
            let v = crate::mcp::tools::fleet_topology_value(state).await;
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": v })
        }
        "swarm_list" => {
            let guard = state.read().await;
            let mut swarms: Vec<crate::mcp::swarm::SwarmSummary> =
                guard.swarms().values().map(|s| s.summarize()).collect();
            swarms.sort_by(|a, b| a.swarm_id.cmp(&b.swarm_id));
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "swarms": swarms,
            } })
        }
        "swarm_kill" => {
            let swarm_id = value
                .get("params")
                .and_then(|p| p.get("swarm_id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if swarm_id.trim().is_empty() {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": "swarm_id must not be empty" } });
            }
            let mut guard = state.write().await;
            match crate::mcp::swarm::terminate_swarm(
                guard.swarms_mut(),
                &swarm_id,
                std::time::Instant::now(),
            ) {
                Ok(outcome) => serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "result": outcome }),
                Err(crate::mcp::swarm::SwarmError::Invalid(message))
                | Err(crate::mcp::swarm::SwarmError::BudgetExceeded(message)) => {
                    serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": message } })
                }
                Err(internal @ crate::mcp::swarm::SwarmError::Internal(_)) => {
                    serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": internal.to_string() } })
                }
            }
        }
        "job_cancel" => {
            let job_id = value
                .get("params")
                .and_then(|p| p.get("job_id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if job_id.trim().is_empty() {
                return serde_json::json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32602, "message": "job_id must not be empty" } });
            }
            let mut guard = state.write().await;
            let providers = guard.job_cancel(&job_id);
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
                "job_id": job_id,
                "cancelled": !providers.is_empty(),
                "providers": providers,
            } })
        }
        _ => serde_json::json!({ "jsonrpc": "2.0", "id": id,
            "error": { "code": -32601, "message": format!("method not found: {method}") } }),
    }
}

/// Map a throttle level name to its cgroup weight. `high` is the
/// README's word for maximum throttling (alias of `critical`).
pub fn throttle_weight_for_level(level: &str) -> Option<u32> {
    use crate::governor::cgroup::{WEIGHT_TRICKLE, WEIGHT_WARNING};
    match level.trim().to_ascii_lowercase().as_str() {
        "warning" => Some(WEIGHT_WARNING),
        "critical" | "high" => Some(WEIGHT_TRICKLE),
        _ => None,
    }
}

/// Maximum bytes buffered in RAM for one inbound IPC frame.
/// Overlong frames are drained unbuffered and answered `-32600`
/// (server) or rejected as invalid data (client).
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

/// Bound for one client request/response exchange so a stalled
/// daemon cannot hang CLI callers forever.
pub const IPC_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// One frame read from an IPC byte stream.
enum IpcFrame {
    /// A complete newline-terminated (or EOF-terminated) frame.
    Complete(Vec<u8>),
    /// A frame past the byte cap, already drained through its
    /// terminator.
    Overlong,
    /// Clean EOF with zero buffered bytes.
    Eof,
}

/// Read one newline-delimited frame without ever buffering more
/// than [`MAX_IPC_FRAME_BYTES`] for it: overlong frames are
/// drained unbuffered through their newline (or EOF) and reported
/// as [`IpcFrame::Overlong`] instead of being accumulated.
async fn read_bounded_frame<R>(reader: &mut BufReader<R>) -> io::Result<IpcFrame>
where
    R: AsyncRead + Unpin,
{
    enum Step {
        Eof,
        Take { take: usize, newline: bool },
    }
    let mut frame: Vec<u8> = Vec::new();
    let mut overlong = false;
    loop {
        let step = {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                Step::Eof
            } else {
                let (take, newline) = match chunk.iter().position(|&byte| byte == b'\n') {
                    Some(index) => (index + 1, true),
                    None => (chunk.len(), false),
                };
                if !overlong && frame.len() + take <= MAX_IPC_FRAME_BYTES {
                    frame.extend_from_slice(&chunk[..take]);
                } else {
                    overlong = true;
                    frame.clear();
                }
                Step::Take { take, newline }
            }
        };
        match step {
            Step::Eof => {
                if overlong {
                    return Ok(IpcFrame::Overlong);
                }
                if frame.is_empty() {
                    return Ok(IpcFrame::Eof);
                }
                return Ok(IpcFrame::Complete(frame));
            }
            Step::Take { take, newline } => {
                reader.consume(take);
                if newline {
                    if overlong {
                        return Ok(IpcFrame::Overlong);
                    }
                    return Ok(IpcFrame::Complete(frame));
                }
            }
        }
    }
}

/// Write one JSON-RPC response line.
async fn write_ipc_response<W>(writer: &mut W, response: &Value) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(serde_json::to_string(response)?.as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

/// One accepted connection: newline-delimited JSON-RPC in, single
/// JSON line per request out. Generic over the byte stream so Unix
/// sockets and Windows named pipes share framing. Overlong frames
/// and non-UTF-8 bytes are answered with an error while the
/// connection keeps serving later lines.
async fn serve_conn<S>(stream: S, state: SharedState) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    loop {
        match read_bounded_frame(&mut reader).await? {
            IpcFrame::Eof => break,
            IpcFrame::Overlong => {
                let response = serde_json::json!({ "jsonrpc": "2.0", "id": Value::Null,
                    "error": { "code": -32600,
                        "message": "ipc frame exceeds 1048576 byte limit" } });
                write_ipc_response(&mut writer, &response).await?;
            }
            IpcFrame::Complete(bytes) => {
                let line = match String::from_utf8(bytes) {
                    Ok(line) => line,
                    Err(_) => {
                        let response = serde_json::json!({ "jsonrpc": "2.0", "id": Value::Null,
                            "error": { "code": -32700,
                                "message": "parse error: frame is not valid UTF-8" } });
                        write_ipc_response(&mut writer, &response).await?;
                        continue;
                    }
                };
                if line.trim().is_empty() {
                    continue;
                }
                let response = match serde_json::from_str::<Value>(&line) {
                    Ok(value) => handle_ipc_request(value, &state).await,
                    Err(e) => serde_json::json!({ "jsonrpc": "2.0", "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {e}") } }),
                };
                write_ipc_response(&mut writer, &response).await?;
            }
        }
    }
    Ok(())
}

/// Bound IPC server.
pub struct IpcServer {
    path: PathBuf,
    #[cfg(unix)]
    listener: UnixListener,
    /// Named-pipe instances are created per accept (no persistent
    /// listener object), so the server only retains the name — plus
    /// the first instance, created synchronously at bind so the pipe
    /// exists before any client can dial (mirrors the unix socket
    /// file appearing at bind).
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    first: std::sync::Mutex<Option<NamedPipeServer>>,
    state: SharedState,
}

#[cfg(unix)]
fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

impl IpcServer {
    /// Bind `path` (removing a stale socket first) with `0600` permissions.
    /// Symlinks at `path` or its parent, and directories at `path`,
    /// fail closed instead of being followed or unlinked.
    #[cfg(unix)]
    pub async fn bind(path: &Path, state: SharedState) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            if is_symlink(parent) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ipc socket parent is a symlink, refusing: {}",
                        parent.display()
                    ),
                ));
            }
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("ipc socket path is a symlink, refusing: {}", path.display()),
                ));
            }
            Ok(meta) if meta.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ipc socket path is a directory, refusing: {}",
                        path.display()
                    ),
                ));
            }
            Ok(_) => {
                let _ = std::fs::remove_file(path);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            path: path.to_path_buf(),
            listener,
            state,
        })
    }

    /// Bind the named pipe for `path` (see [`pipe_name_for`]). The
    /// first instance is created (and held) here with first-pipe-
    /// instance exclusivity: a taken name fails the bind (pipes
    /// leave no stale files, so taken always means a live daemon),
    /// and holding it closes the dial-before-serve race. The pipe
    /// then gets an owner + SYSTEM DACL (the unix `0600`); a DACL
    /// failure fails the bind rather than serving world-dialable.
    #[cfg(windows)]
    pub async fn bind(path: &Path, state: SharedState) -> io::Result<Self> {
        let pipe_name = pipe_name_for(path);
        let first = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_name)?;
        // Synchronous with creation (no await between): the default
        // DACL window is microseconds at bind, and the pipe DACL
        // then covers every instance the accept loop creates.
        crate::winacl::restrict_pipe_dacl(&pipe_name)?;
        Ok(Self {
            path: path.to_path_buf(),
            pipe_name,
            first: std::sync::Mutex::new(Some(first)),
            state,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accept loop; runs until the listener errors fatally.
    #[cfg(unix)]
    pub async fn serve(&self) -> io::Result<()> {
        loop {
            let (stream, _) = self.listener.accept().await?;
            let state = self.state.clone();
            tokio::spawn(async move {
                if let Err(e) = serve_conn(stream, state).await {
                    eprintln!("runner: ipc connection error: {e}");
                }
            });
        }
    }

    /// Accept loop; runs until instance creation fails fatally. The
    /// first iteration serves the instance held since bind, later
    /// ones create fresh instances — each waits for a client, then
    /// hands it to a task and loops for the next.
    #[cfg(windows)]
    pub async fn serve(&self) -> io::Result<()> {
        loop {
            let held = self.first.lock().unwrap_or_else(|e| e.into_inner()).take();
            let pipe = match held {
                Some(pipe) => pipe,
                None => ServerOptions::new().create(&self.pipe_name)?,
            };
            pipe.connect().await?;
            let state = self.state.clone();
            tokio::spawn(async move {
                if let Err(e) = serve_conn(pipe, state).await {
                    eprintln!("runner: ipc connection error: {e}");
                }
            });
        }
    }
}

/// Client: send one method call and wait for the response object.
pub async fn ipc_call(path: &Path, method: &str) -> io::Result<Value> {
    ipc_call_with(path, method, None).await
}

/// Client: method call with optional params.
#[cfg(unix)]
pub async fn ipc_call_with(path: &Path, method: &str, params: Option<Value>) -> io::Result<Value> {
    ipc_call_with_inner(path, method, params).await
}

/// Windows client: open the pipe for `path` (same name rule as
/// the server, so TempDir tests dial their own instance). A missing
/// pipe fails fast (no daemon); a busy pipe retries briefly while
/// the server recreates its accept instance.
#[cfg(windows)]
pub async fn ipc_call_with(path: &Path, method: &str, params: Option<Value>) -> io::Result<Value> {
    let name = pipe_name_for(path);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let stream: NamedPipeClient = loop {
        match ClientOptions::new().open(&name) {
            Ok(client) => break client,
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => return Err(e),
        }
    };
    ipc_roundtrip_with_timeout(stream, method, params, IPC_CALL_TIMEOUT).await
}

#[cfg(unix)]
async fn ipc_call_with_inner(
    path: &Path,
    method: &str,
    params: Option<Value>,
) -> io::Result<Value> {
    let stream = UnixStream::connect(path).await?;
    ipc_roundtrip_with_timeout(stream, method, params, IPC_CALL_TIMEOUT).await
}

/// One JSON-RPC exchange bounded by `timeout`; a stalled daemon
/// surfaces `TimedOut` instead of hanging the caller forever.
async fn ipc_roundtrip_with_timeout<S>(
    stream: S,
    method: &str,
    params: Option<Value>,
    timeout: Duration,
) -> io::Result<Value>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::time::timeout(timeout, ipc_roundtrip(stream, method, params)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ipc request timed out",
        )),
    }
}

/// One JSON-RPC exchange over any byte stream; shared by the Unix
/// and Windows clients so framing can never drift apart. The
/// response frame is byte-bounded and must be valid UTF-8 JSON.
async fn ipc_roundtrip<S>(stream: S, method: &str, params: Option<Value>) -> io::Result<Value>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut req = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method });
    if let Some(params) = params {
        req["params"] = params;
    }
    writer
        .write_all(serde_json::to_string(&req)?.as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    let mut reader = BufReader::new(reader);
    let bytes = match read_bounded_frame(&mut reader).await? {
        IpcFrame::Eof => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "ipc: no response",
            ));
        }
        IpcFrame::Overlong => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ipc frame exceeds 1048576 byte limit",
            ));
        }
        IpcFrame::Complete(bytes) => bytes,
    };
    let line = String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "ipc response is not valid UTF-8",
        )
    })?;
    serde_json::from_str(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::supervisor::new_shared_state;

    #[tokio::test]
    async fn ping_roundtrip_over_socket() {
        let dir = crate::test_support::TempDir::new("ipc").unwrap();
        let path = dir.path().join("runner.sock");
        let server = std::sync::Arc::new(IpcServer::bind(&path, new_shared_state()).await.unwrap());
        let task = tokio::spawn(async move { server.serve().await });
        let res = ipc_call(&path, "ping").await.unwrap();
        assert_eq!(res["result"], "pong");
        task.abort();
    }

    #[tokio::test]
    async fn mesh_revoke_drops_live_peer() {
        let dir = crate::test_support::TempDir::new("ipc-revoke").unwrap();
        let path = dir.path().join("runner.sock");
        let state = new_shared_state();
        state.write().await.add_peer(crate::config::PeerRecord {
            node_id: "peer-gone".to_string(),
            public_key: "pk".to_string(),
            endpoint: None,
            max_cores: 2,
            max_ram_mb: 256,
            max_vram_mb: None,
            capabilities: Vec::new(),
            gpu_skus: Vec::new(),
            gpu_count: None,
            status: "active".to_string(),
            host_id: None,
            node_origin: crate::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        });
        let server = std::sync::Arc::new(IpcServer::bind(&path, state.clone()).await.unwrap());
        let task = tokio::spawn(async move { server.serve().await });
        let params = serde_json::json!({ "node_id": "peer-gone" });
        let res = ipc_call_with(&path, "mesh_revoke", Some(params))
            .await
            .unwrap();
        assert_eq!(res["result"]["removed"], true);
        assert!(state.read().await.peers().is_empty());
        let missing = ipc_call_with(
            &path,
            "mesh_revoke",
            Some(serde_json::json!({ "node_id": "peer-gone" })),
        )
        .await
        .unwrap();
        assert_eq!(missing["result"]["removed"], false);
        let empty = ipc_call_with(
            &path,
            "mesh_revoke",
            Some(serde_json::json!({ "node_id": "  " })),
        )
        .await
        .unwrap();
        assert!(empty.get("error").is_some(), "{empty}");
        task.abort();
    }

    // Pipe names: production marker passes through literally, test
    // paths derive unique names that never collide with it.
    #[cfg(windows)]
    #[test]
    fn pipe_name_for_routes_production_and_tests() {
        use std::path::Path;
        assert_eq!(
            pipe_name_for(Path::new(r"\\.\pipe\runner-ipc")),
            r"\\.\pipe\runner-ipc"
        );
        let derived = pipe_name_for(Path::new(r"C:\Temp\runner-test-1\runner.sock"));
        assert!(derived.starts_with(r"\\.\pipe\runner-test-"), "{derived}");
        assert!(derived.contains("runner.sock"), "{derived}");
        assert_ne!(derived, PIPE_NAME);
        // Same stem from different dirs must not share a pipe
        // (parallel tests bind simultaneously).
        let other = pipe_name_for(Path::new(r"C:\Temp\runner-test-2\runner.sock"));
        assert_ne!(derived, other);
        // Same path re-derives the same name (server/client agree,
        // rebinds land on the same pipe).
        assert_eq!(
            derived,
            pipe_name_for(Path::new(r"C:\Temp\runner-test-1\runner.sock"))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_has_owner_only_permissions() {
        use std::os::unix::fs::MetadataExt;
        let dir = crate::test_support::TempDir::new("ipc-perm").unwrap();
        let path = dir.path().join("runner.sock");
        let server = IpcServer::bind(&path, new_shared_state()).await.unwrap();
        let mode = std::fs::metadata(server.path()).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Socket override: explicit paths win, blanks fall through
    // (previous value restored — env is process-global).
    #[test]
    fn sock_override_respects_explicit_paths_only() {
        let prior = std::env::var("RUNNER_SOCK").ok();
        std::env::set_var("RUNNER_SOCK", "  /tmp/hermetic.sock  ");
        assert_eq!(sock_override(), Some(PathBuf::from("/tmp/hermetic.sock")));
        assert_eq!(resolve_sock_path(), PathBuf::from("/tmp/hermetic.sock"));
        std::env::set_var("RUNNER_SOCK", "   ");
        assert_eq!(sock_override(), None);
        match prior {
            Some(value) => std::env::set_var("RUNNER_SOCK", value),
            None => std::env::remove_var("RUNNER_SOCK"),
        }
    }

    fn cloud_req(method: &str, params: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
    }

    #[tokio::test]
    async fn swarm_list_and_kill_roundtrip() {
        use crate::mcp::swarm;
        use std::time::Instant;

        let state = new_shared_state();
        // Empty table lists clean.
        let res = handle_ipc_request(cloud_req("swarm_list", serde_json::json!({})), &state).await;
        assert_eq!(res["result"]["swarms"].as_array().unwrap().len(), 0);
        // Seed two sessions through the protocol (one drained).
        {
            let mut guard = state.write().await;
            let now = Instant::now();
            swarm::register_agent(guard.swarms_mut(), "beta", "a", "builder", 0, now).unwrap();
            swarm::register_agent(guard.swarms_mut(), "alpha", "b", "tester", 0, now).unwrap();
            swarm::transition_swarm_status(
                guard.swarms_mut(),
                "beta",
                swarm::SwarmStatus::Draining,
                now,
            )
            .unwrap();
        }
        let res = handle_ipc_request(cloud_req("swarm_list", serde_json::json!({})), &state).await;
        let swarms = res["result"]["swarms"].as_array().unwrap();
        assert_eq!(swarms.len(), 2);
        assert_eq!(swarms[0]["swarm_id"], "alpha");
        assert_eq!(swarms[0]["status"], "active");
        assert_eq!(swarms[0]["member_count"], 1);
        assert_eq!(swarms[1]["status"], "draining");
        // Kill reclaims and reports; unknown ids fail closed.
        let res = handle_ipc_request(
            cloud_req("swarm_kill", serde_json::json!({ "swarm_id": "alpha" })),
            &state,
        )
        .await;
        assert_eq!(res["result"]["status"], "terminated");
        assert_eq!(res["result"]["slices_reclaimed"], 1);
        let res = handle_ipc_request(
            cloud_req("swarm_kill", serde_json::json!({ "swarm_id": "ghost" })),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
        let res = handle_ipc_request(
            cloud_req("swarm_kill", serde_json::json!({ "swarm_id": "  " })),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
    }

    async fn seeded_state() -> crate::governor::supervisor::SharedState {
        let state = new_shared_state();
        {
            let mut guard = state.write().await;
            guard.add_cloud_node(crate::mesh::cloud::CloudNode {
                id: "i-1".to_string(),
                provider: "digitalocean".to_string(),
                status: "active".to_string(),
                launched_at: 0,
                name: String::new(),
            });
            guard.set_cloud_pool(crate::mesh::cloud::CloudPool::default(), 25.0);
        }
        state
    }

    #[tokio::test]
    async fn cloud_list_reports_nodes_providers_and_cap() {
        let state = seeded_state().await;
        let res = handle_ipc_request(cloud_req("cloud_list", serde_json::json!({})), &state).await;
        let result = &res["result"];
        assert_eq!(result["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(result["nodes"][0]["id"], "i-1");
        assert_eq!(result["providers"]["digitalocean"], false);
        assert_eq!(result["max_monthly_spend_usd"], 25.0);
        // Seeded pool carries no ledger: untracked, zero spend.
        assert_eq!(result["spend_usd"], 0.0);
        assert_eq!(result["spend_tracked"], false);
    }

    #[tokio::test]
    async fn cloud_list_reports_corrupt_ledger_as_error() {
        let dir = crate::test_support::TempDir::new("ipc-ledger").unwrap();
        let ledger_path = dir.path().join("spend_ledger.json");
        std::fs::write(&ledger_path, "{not json").unwrap();
        let pool = crate::mesh::cloud::CloudPool::from_clients(None, None)
            .with_ledger(crate::mesh::cloud::ledger::SpendLedger::new(ledger_path));
        let state = new_shared_state();
        state.write().await.set_cloud_pool(pool, 25.0);
        let res = handle_ipc_request(cloud_req("cloud_list", serde_json::json!({})), &state).await;
        let result = &res["result"];
        // Tracked pool, but the error — not $0.00 — is the signal.
        assert_eq!(result["spend_tracked"], true);
        assert!(result["spend_error"].as_str().unwrap().contains("parse"));
    }

    #[tokio::test]
    async fn cache_stats_and_clear_roundtrip() {
        let state = new_shared_state();
        // No cache attached: honest error, not zeros.
        let res = handle_ipc_request(cloud_req("cache_stats", serde_json::json!({})), &state).await;
        assert!(res.get("error").is_some());

        let dir = crate::test_support::TempDir::new("ipc-cache").unwrap();
        let store = crate::cache::store::CacheStore::open(&dir.path().join("c"), 1 << 30).unwrap();
        store
            .reserve(crate::cache::store::GLOBAL_SCOPE, "k", "v")
            .unwrap();
        state
            .write()
            .await
            .set_cache(crate::cache::server::CacheServerState::new(
                store,
                "http://127.0.0.1:8787".to_string(),
            ));
        assert_eq!(
            state.read().await.cache_base_url().as_deref(),
            Some("http://127.0.0.1:8787")
        );
        let res = handle_ipc_request(cloud_req("cache_stats", serde_json::json!({})), &state).await;
        assert_eq!(res["result"]["entries"], 0);
        assert_eq!(res["result"]["hit_ratio"], 0.0);

        // Clear requires explicit scope.
        let res = handle_ipc_request(cloud_req("cache_clear", serde_json::json!({})), &state).await;
        assert!(res.get("error").is_some());
        let res = handle_ipc_request(
            cloud_req("cache_clear", serde_json::json!({ "all": true })),
            &state,
        )
        .await;
        assert_eq!(res["result"]["removed"], 0);
    }

    #[tokio::test]
    async fn cache_peers_reports_table_snapshot() {
        use crate::cache::server::{CacheServerState, MdnsPeerResolver};
        use crate::mesh::discovery::{DiscoveredNode, LanMetrics, MdnsCachePeerTable};
        use std::time::Instant;

        let state = new_shared_state();
        // No cache attached: honest error, not an empty list.
        let res = handle_ipc_request(cloud_req("cache_peers", serde_json::json!({})), &state).await;
        assert_eq!(res["error"]["code"], -32603);

        let dir = crate::test_support::TempDir::new("ipc-peers").unwrap();
        let store = crate::cache::store::CacheStore::open(&dir.path().join("c"), 1 << 30).unwrap();
        let table = MdnsCachePeerTable::new();
        table.register_heartbeat(
            DiscoveredNode {
                instance: "node-a._runner._tcp.local.".to_string(),
                host: "node-a.local".to_string(),
                port: 9535,
                addrs: vec!["10.0.0.2".parse().unwrap()],
                metrics: Some(LanMetrics {
                    cores: 8,
                    ram_mb: 16384,
                    slots: 4,
                    cache_port: Some(8787),
                    cache_enabled: true,
                    node_id: "node-a".to_string(),
                    cache_token: "tok".to_string(),
                }),
            },
            Instant::now(),
        );
        // Legacy row: listed with blanks, not dropped.
        table.register_heartbeat(
            DiscoveredNode {
                instance: "legacy._runner._tcp.local.".to_string(),
                host: "legacy.local".to_string(),
                port: 9535,
                addrs: vec![],
                metrics: None,
            },
            Instant::now(),
        );
        let mut server_state = CacheServerState::new(store, "http://127.0.0.1:8787".to_string());
        server_state.peers = std::sync::Arc::new(MdnsPeerResolver::with_table(table));
        state.write().await.set_cache(server_state);
        let res = handle_ipc_request(cloud_req("cache_peers", serde_json::json!({})), &state).await;
        let peers = res["result"]["peers"].as_array().unwrap();
        assert_eq!(peers.len(), 2);
        let active = peers.iter().find(|p| p["node_id"] == "node-a").unwrap();
        assert_eq!(active["base_url"], "http://10.0.0.2:8787");
        assert_eq!(active["port"], 8787);
        assert_eq!(active["cache_enabled"], true);
        assert!(active["last_seen_secs"].as_u64().unwrap() < 5);
        let legacy = peers
            .iter()
            .find(|p| p["node_id"] == "legacy._runner._tcp.local.")
            .unwrap();
        assert_eq!(legacy["base_url"], "");
        assert!(legacy["port"].is_null());
        assert_eq!(legacy["cache_enabled"], false);
    }

    #[tokio::test]
    async fn cloud_terminate_rejects_unknown_and_missing_id() {
        let state = seeded_state().await;
        let res = handle_ipc_request(
            cloud_req(
                "cloud_terminate",
                serde_json::json!({ "instance_id": "nope" }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
        let res =
            handle_ipc_request(cloud_req("cloud_terminate", serde_json::json!({})), &state).await;
        assert_eq!(res["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn cloud_mutations_require_a_pool() {
        let bare = new_shared_state();
        bare.write()
            .await
            .add_cloud_node(crate::mesh::cloud::CloudNode {
                id: "i-1".to_string(),
                provider: "digitalocean".to_string(),
                status: "active".to_string(),
                launched_at: 0,
                name: String::new(),
            });
        let res = handle_ipc_request(
            cloud_req(
                "cloud_terminate",
                serde_json::json!({ "instance_id": "i-1" }),
            ),
            &bare,
        )
        .await;
        assert_eq!(res["error"]["code"], -32603);
        let res = handle_ipc_request(cloud_req("cloud_purge", serde_json::json!({})), &bare).await;
        assert_eq!(res["error"]["code"], -32603);
    }

    #[tokio::test]
    async fn cloud_purge_empty_succeeds_without_pool() {
        let res = handle_ipc_request(
            cloud_req("cloud_purge", serde_json::json!({})),
            &new_shared_state(),
        )
        .await;
        assert!(res["result"]["purged"].as_array().unwrap().is_empty());
    }

    #[test]
    fn throttle_levels_map_to_ladder_weights() {
        use crate::governor::cgroup::{WEIGHT_TRICKLE, WEIGHT_WARNING};
        assert_eq!(throttle_weight_for_level("warning"), Some(WEIGHT_WARNING));
        assert_eq!(throttle_weight_for_level("critical"), Some(WEIGHT_TRICKLE));
        // `high` is the README alias for maximum throttling.
        assert_eq!(throttle_weight_for_level("high"), Some(WEIGHT_TRICKLE));
        assert_eq!(throttle_weight_for_level("HIGH"), Some(WEIGHT_TRICKLE));
        assert_eq!(throttle_weight_for_level("medium"), None);
        assert_eq!(throttle_weight_for_level(""), None);
    }

    #[tokio::test]
    async fn throttle_set_engages_and_validates() {
        let state = new_shared_state();
        let res = handle_ipc_request(
            cloud_req(
                "throttle_set",
                serde_json::json!({ "level": "high", "duration_minutes": 5 }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["result"]["level"], "high");
        assert_eq!(res["result"]["cpu_weight"], 1);
        assert_eq!(res["result"]["duration_minutes"], 5);
        // Latch visible on shared state until expiry.
        let now = std::time::Instant::now();
        assert_eq!(state.read().await.throttle_weight(now), Some(1));

        // Invalid level and zero duration reject with -32602.
        let res = handle_ipc_request(
            cloud_req(
                "throttle_set",
                serde_json::json!({ "level": "medium", "duration_minutes": 5 }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
        let res = handle_ipc_request(
            cloud_req(
                "throttle_set",
                serde_json::json!({ "level": "warning", "duration_minutes": 0 }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn reserve_arm_bills_and_denies_over_budget() {
        use crate::mcp::reservation::ScriptHooks;
        let state = new_shared_state();
        let hooks = std::sync::Arc::new(ScriptHooks::default());
        state.write().await.set_reservation_hooks(hooks.clone());
        let params = serde_json::json!({
            "cores": 2.0, "memory_mb": 1024, "duration_secs": 60,
        });
        let res = handle_ipc_request(cloud_req("reserve", params.clone()), &state).await;
        let id = res["result"]["reservation_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            hooks.calls.lock().unwrap().clone(),
            vec!["budget".to_string(), format!("grant:{id}")]
        );
        *hooks.deny_budget_with.lock().unwrap() = Some("cap hit".to_string());
        let res = handle_ipc_request(cloud_req("reserve", params), &state).await;
        assert_eq!(res["error"]["code"], -32603);
        assert!(
            res["error"]["message"]
                .as_str()
                .unwrap()
                .contains("cap hit"),
            "{res}"
        );
    }

    #[tokio::test]
    async fn undrain_is_idempotent_and_validates() {
        let state = new_shared_state();
        state
            .write()
            .await
            .drain_node("node-1".to_string(), "upgrade".to_string());
        let params = serde_json::json!({ "node_id": "node-1" });
        let res = handle_ipc_request(cloud_req("undrain", params.clone()), &state).await;
        assert_eq!(res["result"]["node_id"], "node-1");
        assert_eq!(res["result"]["undrained"], true);
        assert!(state.read().await.drained_nodes().is_empty());
        // Second lift reports false instead of erroring.
        let res = handle_ipc_request(cloud_req("undrain", params), &state).await;
        assert_eq!(res["result"]["undrained"], false);
        // Unknown ids report false too.
        let res = handle_ipc_request(
            cloud_req("undrain", serde_json::json!({ "node_id": "ghost" })),
            &state,
        )
        .await;
        assert_eq!(res["result"]["undrained"], false);
        // Empty ids fail closed.
        let res = handle_ipc_request(
            cloud_req("undrain", serde_json::json!({ "node_id": "  " })),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn set_selection_policy_roundtrips_and_rejects_unknown() {
        let state = new_shared_state();
        for (policy, name) in [
            ("max-headroom", "max-headroom"),
            ("local-first", "local-first"),
            ("best-fit", "best-fit"),
        ] {
            let res = handle_ipc_request(
                cloud_req(
                    "set_selection_policy",
                    serde_json::json!({ "policy": policy }),
                ),
                &state,
            )
            .await;
            assert_eq!(res["result"]["selection_policy"], name, "{res}");
        }
        // Unknown policies fail closed without touching state.
        let res = handle_ipc_request(
            cloud_req(
                "set_selection_policy",
                serde_json::json!({ "policy": "round-robin" }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
        assert_eq!(
            state.read().await.selection_policy,
            crate::mesh::peer::SelectionPolicy::BestFit
        );
        // Missing policy param fails closed too.
        let res = handle_ipc_request(
            cloud_req("set_selection_policy", serde_json::json!({})),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn snapshot_carries_policy_and_gpu_devices() {
        let state = new_shared_state();
        state
            .write()
            .await
            .set_selection_policy(crate::mesh::peer::SelectionPolicy::MaxHeadroom);
        let res = handle_ipc_request(cloud_req("snapshot", serde_json::json!({})), &state).await;
        assert_eq!(res["result"]["selection_policy"], "max-headroom");
        assert!(res["result"]["gpu_devices"].is_array(), "{res}");
        // Pre-existing keys survive alongside.
        assert!(res["result"]["in_flight"].is_number(), "{res}");
        assert!(res["result"]["wan_peers"].is_array(), "{res}");
    }

    fn machine_req(method: &str, params: serde_json::Value) -> Value {
        serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
    }

    async fn seeded_machine_state(dir: &Path) -> SharedState {
        let state = new_shared_state();
        let mut config = crate::config::RunnerConfig::default();
        config.sandbox.machines.dir = Some(dir.to_path_buf());
        state.write().await.seed_from_config(&config);
        state
    }

    #[tokio::test]
    async fn machine_ipc_list_fork_control_roundtrip() {
        use crate::fs::machine::{MachineBackend, NewMachineSpec, WorkloadProfile};

        let dir = crate::test_support::TempDir::new("ipc-mach").unwrap();
        let root = dir.path().join("machines");
        let state = seeded_machine_state(&root).await;
        // Seed one process machine directly through the store.
        let store = crate::fs::machine::MachineStore::open(root.clone(), 16, 8).unwrap();
        store
            .create_machine(&NewMachineSpec::named(
                "dev",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();

        let res =
            handle_ipc_request(machine_req("machine_list", serde_json::json!({})), &state).await;
        assert_eq!(res["result"]["machines"].as_array().unwrap().len(), 1);

        let res = handle_ipc_request(
            machine_req(
                "machine_fork",
                serde_json::json!({ "parent": "dev", "fork_name": "dev2" }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["result"]["machine"]["name"], "dev2");
        assert_eq!(res["result"]["machine"]["fork_generation"], 1);

        let res = handle_ipc_request(
            machine_req(
                "machine_control",
                serde_json::json!({ "name": "dev", "action": "start" }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["result"]["machine"]["state"], "running");

        // Traversal names fail closed with -32602.
        let res = handle_ipc_request(
            machine_req(
                "machine_control",
                serde_json::json!({ "name": "../dev", "action": "start" }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
        let res = handle_ipc_request(
            machine_req(
                "machine_fork",
                serde_json::json!({ "parent": "dev", "fork_name": "../../x" }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
        // Unknown action fails closed with -32602.
        let res = handle_ipc_request(
            machine_req(
                "machine_control",
                serde_json::json!({ "name": "dev", "action": "explode" }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn machine_ipc_fork_refuses_microvm_parents() {
        use crate::fs::machine::{MachineBackend, NewMachineSpec, WorkloadProfile};

        let dir = crate::test_support::TempDir::new("ipc-mach-vm").unwrap();
        let root = dir.path().join("machines");
        let state = seeded_machine_state(&root).await;
        let store = crate::fs::machine::MachineStore::open(root.clone(), 16, 8).unwrap();
        store
            .create_machine(&NewMachineSpec::named(
                "vm",
                MachineBackend::Microvm,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let res = handle_ipc_request(
            machine_req(
                "machine_fork",
                serde_json::json!({ "parent": "vm", "fork_name": "vm2" }),
            ),
            &state,
        )
        .await;
        assert_eq!(res["error"]["code"], -32603);
        assert!(
            res["error"]["message"]
                .as_str()
                .unwrap()
                .contains("microvm"),
            "{res}"
        );
    }

    async fn read_response_line(reader: &mut BufReader<tokio::io::DuplexStream>) -> Value {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    #[tokio::test]
    async fn oversized_frame_rejected_and_connection_stays_alive() {
        let (mut client, server_side) = tokio::io::duplex(4 * 1024 * 1024);
        let serve = tokio::spawn(async move { serve_conn(server_side, new_shared_state()).await });
        let pad = "a".repeat(MAX_IPC_FRAME_BYTES + 1024);
        let oversized =
            format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{pad}\"}}");
        client
            .write_all(
                format!("{oversized}\n{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}}\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut reader = BufReader::new(client);
        let rejected = read_response_line(&mut reader).await;
        assert_eq!(rejected["error"]["code"], -32600);
        assert!(
            rejected["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("exceeds 1048576 byte limit")),
            "{rejected}"
        );
        let answered = read_response_line(&mut reader).await;
        assert_eq!(answered["id"], 7);
        assert_eq!(answered["result"], "pong");
        drop(reader);
        serve.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn invalid_utf8_frame_isolated_without_dropping_connection() {
        let (mut client, server_side) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn(async move { serve_conn(server_side, new_shared_state()).await });
        client.write_all(b"\xff\xfe\x00bad\n").await.unwrap();
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(client);
        let rejected = read_response_line(&mut reader).await;
        assert_eq!(rejected["error"]["code"], -32700);
        let answered = read_response_line(&mut reader).await;
        assert_eq!(answered["id"], 3);
        assert_eq!(answered["result"], "pong");
        drop(reader);
        serve.await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_refuses_symlinks_and_directories() {
        let dir = crate::test_support::TempDir::new("ipc-bind-guard").unwrap();
        let target = dir.path().join("target.sock");
        // A symlink at the socket path fails closed.
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = IpcServer::bind(&link, new_shared_state())
            .await
            .err()
            .expect("symlink socket path must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(is_symlink(&link), "refused bind unlinked the symlink");
        // A directory at the socket path fails closed.
        let occupied = dir.path().join("occupied.sock");
        std::fs::create_dir(&occupied).unwrap();
        let err = IpcServer::bind(&occupied, new_shared_state())
            .await
            .err()
            .expect("directory socket path must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("directory"), "{err}");
        // A symlinked parent fails closed.
        let real_parent = dir.path().join("real");
        std::fs::create_dir(&real_parent).unwrap();
        let link_parent = dir.path().join("linkparent");
        std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
        let err = IpcServer::bind(&link_parent.join("runner.sock"), new_shared_state())
            .await
            .err()
            .expect("symlinked parent must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[tokio::test]
    async fn roundtrip_times_out_on_a_stalled_server() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut reader = BufReader::new(&mut server_side);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let err = ipc_roundtrip_with_timeout(client_side, "ping", None, Duration::from_millis(100))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("timed out"), "{err}");
    }
}

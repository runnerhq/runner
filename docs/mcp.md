# Agent Integration via MCP

`runner` exposes its supervisor controls to AI coding agents (Cursor,
Claude Code, Antigravity, generic MCP clients) through a JSON-RPC 2.0
Model Context Protocol server on stdio. Agents query host health and
govern CI pressure without touching the terminal.

## One-command registration

```bash
# Cursor (writes ~/.cursor/mcp.json, merged, originals preserved)
runner mcp install --target cursor

# Claude Desktop (writes ~/.config/Claude/claude_desktop_config.json)
runner mcp install --target claude

# Anything else (prints the snippet; paste it into your client config)
runner mcp install --target generic
```

Registration is merge-only: existing servers are preserved, the previous
file is backed up to `<file>.json.bak`, and invalid JSON is never
touched (the snippet prints instead). For Claude Code's project scope,
paste the generic snippet into `.mcp.json`, or run
`claude mcp add runner -- <path-to-runner> mcp`. Restart the agent
client after installing.

## Daemon convergence (v1.1.0)

State-changing tools (`reserve_host_resources`,
`release_host_resources`, `throttle_runner`, `drain_node`,
`request_cloud_capacity`) and both status queries execute against
the LIVE daemon over the IPC socket — the same state `runner
status`, `runner throttle`, and the coordinator loop see. When the
daemon is unreachable, the server transparently falls back to local
in-process state (today's standalone behavior) and notes it on
stderr; stdio JSON-RPC is never polluted. Tool input/output
schemas are unchanged by this routing (see the frozen contracts
below and `tests/test_schema_freeze.rs`).

## What agents can do

The server speaks newline-delimited JSON-RPC on stdio
(`initialize`, `tools/list`, `tools/call`). Twenty tools are exposed:

| Tool | Purpose |
|---|---|
| `get_ci_status` | Host health, PSI pressure, slots, queues, reservations, GPU SKUs, best-fit default |
| `get_fleet_topology` | Local / trusted-peer / cloud compute split, per-node SKUs, selection default |
| `reserve_host_resources` | Hold CPU/RAM headroom for local agent work |
| `release_host_resources` | Release a reservation |
| `throttle_runner` | Force weights down (`warning`/`critical`) for a duration — never freezes |
| `request_cloud_capacity` | Burst to cloud within the pre-approved spend cap |
| `drain_node` | Stop dispatching new jobs to a node |
| `diagnose_system` | Host diagnostics (kernel, cgroups, KVM, eBPF, daemon, egress) as JSON |
| `test_provider` | Verify CI provider credentials and connectivity |
| `exec_command` | Run a command under zero-freeze governance; capture output; process-tier GPU overrides |
| `manage_cloud_capacity` | List, terminate, or purge daemon cloud burst workers |
| `get_cache_stats` | LAN cache entries, size, hits, misses, bandwidth saved |
| `register_swarm_agent` | Join an agent swarm; draw a headroom slice under a lease |
| `leave_swarm` | Leave an agent swarm; return the headroom slice |
| `runner_snapshot` | Checkpoint and roll back workspaces with copy-on-write snapshots |
| `get_flake_bisect` | Flake score, pass/fail timeline, and bisect revision hints |
| `machine_create` | Create a persistent named sandbox machine for agents |
| `machine_fork` | Fork a parent machine into an independent child slot |
| `machine_exec` | Execute a command in a machine (any backend); capture output |
| `machine_control` | List, inspect, or lifecycle-control machines |

Example — check status, then throttle a noisy neighbor during a demo:

```jsonc
// tools/call get_ci_status (no arguments)
{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
 "params": {"name": "get_ci_status", "arguments": {}}}

// tools/call throttle_runner
{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
 "params": {"name": "throttle_runner",
           "arguments": {"level": "warning", "duration_minutes": 30}}}
```

Manual stdio smoke test without an agent client:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | runner mcp
```

## Frozen tool contracts (v1.0)

Input schemas are served verbatim by `tools/list`; results render as
JSON into the text content block. Errors use JSON-RPC codes:
`-32601` unknown tool, `-32602` invalid params, `-32603` internal.
`tests/test_schema_freeze.rs` pins every name and input schema —
changes must update this doc and that test together.

`get_ci_status` — input `{}`. Output: `status`, `version`, `host`
(same shape as `runner status`, including `gpu_devices`),
`scheduling` (`default_selection_policy`: `best-fit` unless the
fleet overrides it; per-job `policy-*` labels override),
`concurrency`, `governor` (`last_weight`, `last_slots`,
`afk_boost`, `afk_mode`), `reservations` (`id`, `cores`, `ram_mb`,
`reason`), `drained_nodes`, `forges` (per-forge poll health).

`get_fleet_topology` — input `{}`. Output: `local`
(`total_cores`, `physical_cores`, `available_memory_bytes`,
`max_slots`, `cpu_level`, `gpu_devices`), `scheduling`
(`default_selection_policy`), `wan_peers` (each with
`gpu_skus` and `gpu_count` when advertised), `cloud_nodes`,
`drained_nodes`.

`reserve_host_resources` — input: `cores` (number, required, finite
\> 0), `reason` (string, optional), plus memory from `memory_mb`
(integer, v2) or `ram_gb` (number, v1) and duration from
`duration_secs` (integer, v2) or `duration_minutes` (integer, v1);
v2 fields win when both are present. `priority` (v2, `low`|`normal`|
`high`|`critical`, default `normal`) ranks preemption. Output:
`reservation_id`, `cores`, `ram_mb`, `priority`, `duration_secs`,
`preempted` (evicted ids, empty when the table had room), `reason`.
When the table is full, a strictly higher priority evicts the lowest
leases whose headroom covers the request; otherwise a full table
denies with `-32603` (retryable). Live reservations scale batch
intake slots down until release or expiry. With
`[reservations] monthly_spend_cap_usd` set, grants whose estimated
cost exceeds the remaining budget deny fail-closed (`-32603`); every
grant, release, and preemption lands in the spend ledger and the
SHA-256 audit trail. Natural expiry stamps the ledger, audits
`reservation <id> expired naturally; headroom reclaimed`, and
restores batch slots on the next tick.

`release_host_resources` — input: `reservation_id` (string,
required). Output: `released`. Unknown id → `-32602`.

`throttle_runner` — input: `level` (required, `warning`|`critical`),
`duration_minutes` (integer, required, \> 0). Output: `level`,
`cpu_weight` (25 or 1), `duration_minutes`. Never freezes.

`request_cloud_capacity` — input: `provider` (required,
`digitalocean`|`render`), `max_instances` (integer, required, \> 0),
`duration_hours` (number, required, finite \> 0), `reason` (string,
required). Output when denied: `approved: false`, `reason` (zero
spend cap or missing provider token). Output when approved:
`approved: true`, `provider`, `node_id`, `node_status`,
`max_instances`, `duration_hours`, `budget_cap_usd`. One instance
per call; nodes self-terminate after 5 idle minutes.

`drain_node` — input: `node_id` (string, required, non-empty),
`reason` (string, required). Output: `drained`.

`diagnose_system` — input: `egress` (boolean, optional),
`enterprise` (boolean, optional). Output: the `runner doctor --format
json` report (`checks` with `name`/`status`/`detail`, plus `ok`) with
a `forges` health map merged in.

`test_provider` — input: `provider` (required,
`github`|`gitlab`|`bitbucket`|`local`). Output: `provider`, `ok`
(boolean), `lines` (human-readable diagnostics, including rotation
guidance on credential rejection).

`exec_command` — input: `command` (string array, required,
non-empty), `timeout_secs` (integer, optional, default 60, ≥ 1),
`env` (object, optional), `driver` (`process` default |
`container`), plus container-only `image` (string),
`no_network` (boolean), `volumes` (string array of
`host:container[:ro]`), `gpus` (string array of CDI requests:
`all`, `kind=name`, or a bare device name), `kvm` (boolean),
`strict_devices` (boolean; fail closed when GPU or KVM
verification fails), plus process-only `selection_policy`
(`best-fit`|`max-headroom`|`local-first`), `gpu_sku` (e.g.
`h100`, `rtx-4090`, `t4`; fails closed when no local card
matches — see `get_ci_status` for inventory), and `gpu_count`
(integer ≥ 1; pins that many local cards, fails closed on 0 or
when fewer qualify — never a smaller pin). Container-only
fields are rejected for `process` and vice versa. Output on
completion: `code`, `stdout`, `stderr`, `elapsed_secs`,
`timeout: false`. Output on timeout: `timeout: true`,
`elapsed_secs` (data, not an RPC error).

`manage_cloud_capacity` — input: `action` (required,
`list`|`terminate`|`purge`), `instance_id` (string, required for
`terminate`). Output for `list`: `action`, `active_nodes`, `nodes`,
`providers`, `spend_usd`, `max_monthly_spend_usd`, `spend_tracked`.
`terminate`/`purge` return the daemon result object. Requires a
running daemon.

`get_cache_stats` — input `{}`. Output when the proxy runs:
`enabled: true` plus `entries`, `size_bytes`, `hits`, `misses`,
`hit_ratio`, `bytes_served`, `bytes_uploaded`, `remote_hits`,
`remote_bytes_imported`, `remote_bytes_served`. Output otherwise:
`enabled: false`. Requires a running daemon.

`register_swarm_agent` — input: `swarm_id` (string, required,
non-empty; created on first use with host ceilings), `agent_id`
(string, required, non-empty), `role` (string, required,
non-empty), `priority` (integer, optional, default 0; higher
preempts lower within the swarm). Output: the `SwarmLease`
(`swarm_id`, `agent_id`, `role`, `priority`, `lease_secs`,
`holds_slice`, `cpu_weight_allocated`/`cpu_weight_max`,
`memory_allocated_mb`/`memory_max_mb`, `active_members`,
`spent_usd`, `spend_cap_usd`). Each member draws one fixed
slice (1.5 cores, 2048 MiB) when one fits; otherwise the member
joins holderless and queues — joins never deny on capacity
(duplicate ids, closed swarms, and blank fields deny with
`-32602`). Members may yield the slice while keeping the lease;
waiters acquire freed slices instantly (FIFO), and a
higher-priority request preempts the lowest strictly-lower
holder. Slice holds accrue to the swarm spend ledger; once
cumulative spend reaches the configured `[swarm]` cap, joins
and execution requests fail closed with `-32602`
(`BudgetExceeded`). Members dispatch one job each across the
process, container, and microvm tiers (draws capped at the
slice); lifecycle events (`status_changed`, `capacity_yielded`,
`agent_preempted`, `budget_updated`) stream on the session bus.
Local state only (no daemon arm yet).

`leave_swarm` — input: `swarm_id` (string, required), `agent_id`
(string, required). Output: the pool-after-release lease shape
plus `left: true`. Unknown swarm or id → `-32602`.

`runner_snapshot` — input: `action` (`create`|`restore`|`list`|`rm`,
required), `name` (string, required except `list`), `force`
(boolean, restores only), `path` (string, workspace root to
discover the repo from; default `.`). Output: per-action JSON
(`snapshot`/`created_secs`, `restored` with `files_restored` /
`entries_removed`, `snapshots` array, `removed`). Checkpoints live
under `<repo>/.runner/snapshots/`, excluding `.git`/`.runner`;
restore reverts snapshotted state freely but deletes untracked
extras only with `force: true`. `force` removes snapshot-relative
extras at every depth and gates file/directory kind replacements
(a directory standing where the snapshot holds a file, or vice
versa); without it, any such case aborts the restore before
modifying anything. Unknown action, bad name, unknown snapshot,
or unforced extras → `-32602`.

`get_flake_bisect` — input: `job_name` (string, optional),
`repo_slug` (string, optional), `include_logs` (boolean, optional,
default false). Blank strings are wildcards. Output: `summary`
(`jobs`, `samples`, `flaky_jobs`, `pass_count`, `fail_count`),
`jobs` (per series: counts, `transitions`, `flaky`, `flake_score`,
`last_good_revision`, `first_bad_revision`, `timeline`),
`log_excerpt` (redacted lines from the newest sample that
captured any, when `include_logs` is true, otherwise null),
`verdict` (`sandbox_tier`,
`egress`, `job_name`, `repo_slug` from that newest sample), and
`governor` (live PSI `cpu_some_avg10` / `memory_some_avg10` /
`io_full_avg10` plus levels, `last_weight`, `last_slots`).
`flake_score` is `transitions / (samples - 1)` when at least two
samples are retained, else `0`. Log text is redacted before it is
stored. A bad argument type is `-32602`. Local state only.

`machine_create` — input: `name` (string, required, store
grammar `[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}`), `backend`
(`auto`|`microvm`|`container`|`process`, default `auto` → the
portable process backend unless configured otherwise),
`profile` (default `agent-workspace`), `agent`
(`claude-code`|`codex`|`opencode`|`muse-cli`, pins sanitized
non-secret harness env), `root` (default `unprivileged`),
`gpu_count` (integer, default 0), `gpu_sku` (string),
`vcpus` (integer, default 2, ≥ 1), `mem_mib` (integer, default
2048, ≥ 1), `services` (boolean, default false). Output: the
created machine record. GPU profiles with zero devices,
nested-docker off its allowlist, bad names, and zero
vcpus/mem → `-32602`; duplicates and capacity → `-32603`.

`machine_fork` — input: `parent` and `fork_name` (strings,
required). Output: the committed child record (independent
workspace copy, `fork_generation = parent + 1`, fresh
`vsock_cid`). Bad names, self-forks, occupied slots, depth and
capacity overflow → `-32602`/`-32603` with zero staging left
behind.

`machine_exec` — input: `name` (string, required), `command`
(string array, required, non-empty with a non-blank head),
`timeout_secs` (integer, default 300, ≥ 1), `cwd` (string,
workspace-relative, confined). All backends: process runs
cwd-confined, container rides the persistent container,
microvm dispatches over vsock to the guest agent. Unrunning
slots and offline supervisors fail closed (`-32602`).
Output mirrors `exec_command`: `code`, `stdout`, `stderr`,
`elapsed_secs`, `timeout` (timeouts are data, not RPC
errors). The validated cwd is exported as
`RUNNER_MACHINE_CWD` (plus `RUNNER_MACHINE_WORKSPACE`); the
runtime owns the actual process cwd. Cwd escapes → `-32602`
before any spawn.

`machine_control` — input: `action`
(`list`|`inspect`|`start`|`pause`|`resume`|`stop`|`rm`,
required), `name` (string, required except `list`). Output:
`list` returns the record array; `inspect`/`start`/`pause`/
`resume`/`stop` return the record; `rm` returns `removed`.
Unknown actions, missing/invalid names, and illegal
transitions (pausing a stopped machine, starting a running
one) → `-32602`; unknown slots → `-32603`.

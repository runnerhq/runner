# Frozen CLI JSON contracts (v1.0)

Machine-readable output shapes for the six JSON CLI surfaces.
`tests/test_schema_freeze.rs` pins every key set — changes must
update this doc and that test together. All six accept
`--format json`: `doctor`, `cache stats`, `cloud list`,
`machine ls`, and `machine inspect` default to `text`, while
`status` defaults to a one-line human summary.

## `runner status --format json`

Prefers the daemon's state-enriched report over IPC; falls back to a
local kernel read when the daemon is down.

- `status`: `"healthy"` (fixed string).
- `version`: semver string (e.g. `"2.11.1"`).
- `host`: `total_cores`, `physical_cores`,
  `available_cores_for_ci`, `total_memory_bytes`,
  `available_memory_bytes`, `psi_pressure` (`cpu_some_avg10`,
  `memory_some_avg10`, `io_full_avg10`, `cpu_level`),
  `cgroup_weight` (number or null), `temperature_c` (number or
  null), `discharging` (boolean), `gpu_devices` (array of `id`,
  `sku` when sensed, `total_mb`, `free_mb`, `compute_cap` when
  sensed; empty where no sensor answers; the array length is the
  local card inventory behind `gpu-count-N` routing).
- `concurrency`: `max_slots`, `active_slots`,
  `queued_github_jobs`, `afk_boost` (boolean), `afk_mode`
  (`"auto"`|`"always"`|`"never"`).
- `scheduling`: `default_selection_policy`
  (`"best-fit"`|`"max-headroom"`|`"local-first"`) — the fleet
  default jobs use unless a `policy-*` label overrides them.
  Daemon-enriched reports carry the live fleet default;
  local reads report the compiled default.
- `active_jobs`: array of `id`, `provider`, `name`,
  `started_unix_ms` — populated on daemon-enriched reports,
  empty on stateless local reads.
- `mesh_nodes`: array of fleet nodes — populated on
  daemon-enriched reports, empty on stateless local reads.
  Peers carry `kind: "peer"`, `node_id`, `status`, `drained`,
  `drain_reason` (null unless drained), `active_jobs` (count),
  `max_cores`, `max_ram_mb`, `max_vram_mb`, `gpu_skus`,
  `gpu_count`, `capabilities`. Cloud nodes carry
  `kind: "cloud"`, `node_id`, `provider`, `status`, `name`,
  `created_unix_ms`.
- `governor_error`: optional string, present only when a kernel
  read failed (safe fallbacks used for the affected fields).
- `forges`: optional per-forge poll-health map, present only on
  daemon-enriched reports.

## `runner doctor --format json`

- `ok`: boolean — false iff any check has status `"fail"`
  (warnings keep `ok: true`; exit code mirrors it).
- `checks`: array of `name` (e.g. `kernel`, `cgroupsv2`, `userns`,
  `kvm`, `ebpf`, `daemon`, `mcp`, `cache`, `guards`, `afk`, `nat`, `wsl`,
  `scheduling`, `machines`, plus `policy`/`audit` with `--enterprise` and
  `egress:*` with `--egress`), `status`
  (`"pass"`|`"warn"`|`"fail"`), `detail` (human-readable string;
  the `nat` detail carries the reflexive address and class, the
  `gpu` detail appends sensed `skus:`, the `scheduling` detail
  names the fleet selection default, and the `machines` detail
  carries the store dir, slot count, CoW/KVM/OCI readiness, and
  GPU count/inventory).

## `runner cache stats --format json`

Requires a running daemon (same `cache_stats` IPC method as the
`get_cache_stats` MCP tool, minus the `enabled` wrapper):
`entries`, `size_bytes`, `hits`, `misses`, `hit_ratio`,
`bytes_served`, `bytes_uploaded`, `remote_hits`,
`remote_bytes_imported`, `remote_bytes_served`.

## `runner cloud list --format json`

The spend surface (there is no separate `spend` command).
Requires a running daemon.

- `nodes`: array of `id`, `provider`, `status`, `uptime`
  (human duration string, e.g. `"3m"`). GPU-burst workers share
  this shape; their profile rate lands in `spend_usd` below.
- `spend_usd`: ledgered month spend (0.0 when untracked).
- `max_monthly_spend_usd`: Super Admin cap (0 disables bursting).
- `spend_tracked`: boolean — false when no ledger backs the pool.
- `spend_error`: string or null — set when the ledger exists but
  is unreadable (fail-closed signal; bursts refused).

## `runner machine ls --format json`

Array of machine records (name-sorted; corrupt slots skipped):
`name`, `id`, `parent_machine` (omitted unless a fork),
`fork_generation`, `backend` (`microvm`|`container`|`process`),
`profile` (`agent_workspace`|`cuda_dev`|`llm_inference`|
`media_pipeline`|`nested_docker`), `state`
(`created`|`running`|`paused`|`stopped`|`failed`), `root_access`,
`services_enabled`, `docker_enabled`, `gpu_sku` (omitted unless
pinned), `gpu_count`, `vcpu_count`, `mem_size_mib`, `vsock_cid`,
`pid`, `created_secs`, `updated_secs`, `snapshot_count`, `env`
(string map, agent-harness vars only — never secrets; omitted
when empty), `tenant_id` (omitted unless tenant-scoped).
Records never carry credentials.

## `runner machine inspect --format json`

One machine record with the `machine ls` key set above.
Unknown slot → nonzero exit with `machine "<name>" does not exist`.

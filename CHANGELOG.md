# Changelog

All notable releases of `runner`. Dates are release-tag dates (UTC).

> Version-note: the tree jumps 0.1.0 → 0.3.0. No 0.2.x was ever cut;
> the 0.3.0 number landed with the open-core workspace refactor while
> 0.1.0 was still the installed release.

## Unreleased

## [2.33.0] - 2026-12-29

Credential, egress, HA, fleet, health, and listen hardening that
landed after v2.32.0.

- **Credentials**: `set_token` rejects CR, LF, and NUL so a token
  cannot inject extra `KEY=value` lines. Unix credential reads
  refuse a file whose mode has any group or world bit set.
- **Secret proxy and egress**: response redaction no longer returns
  the original bytes when headers are non-UTF-8 or lack a
  `\r\n\r\n` boundary. The IPv6 classifier denies link-local,
  site-local, NAT64, Teredo, 6to4, ULA, loopback, and unspecified
  addresses, including `CONNECT [fe80::1]:443`. The nftables
  sandbox ruleset drops `127.0.0.0/8`, `0.0.0.0/8`, `::1/128`,
  `::/128`, and `fe80::/10` before DNS and HTTPS accepts. The
  proxy takes a concurrency permit before spawning a connection,
  times out CONNECT resolution, and counts ClientHello bytes
  against the tunnel cap.
- **Sandbox**: Landlock no longer handles TCP, so public HTTPS is
  not denied by default when no port rules exist. Packet filtering
  stays with nftables and WFP. `PrivateVnet` is refused outside
  the MicroVM path. Short Unix-socket temp directories are created
  with a unique-name retry instead of deleting an existing path.
- **Process exec**: captured local exec clears the child
  environment and restores only a platform allowlist, caller env,
  and the job temp dir. Process-tier agent exec rejects
  `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`,
  `DYLD_LIBRARY_PATH`, and `BASH_ENV`.
- **Control plane**: `POST /api/v1/ha/lease` requires Admin, uses
  the server clock, and clears a live lease only when
  `expected_holder` matches the active holder. The HA replication
  token is accepted only on replicate and lease routes. Expired
  fleet nodes cannot authenticate or refresh themselves by
  heartbeat. Bearer checks hash both tokens before the
  constant-time compare. Unauthenticated `GET /health` returns
  only `status` and `version`; Viewer `GET /api/v1/health` carries
  PSI, governor, cloud, and cache summaries. `runner server` and
  `runner dashboard` refuse a non-loopback plain-HTTP bind unless
  `--allow-insecure-remote` is set.
- **Installer and CI**: `install.ps1` sets User PATH to the install
  directory alone when PATH is empty. CI defaults to
  `contents: read`, pins the windows-cross toolchain, and smokes
  the locally built `runner.exe`.

## [2.32.0] - 2026-12-29

Control-plane authentication, child-scoped egress enforcement,
private sandbox temp directories, secret-proxy byte limits, and
supply-chain pins that landed after v2.31.0.

- **Control plane**: `POST /api/v1/runners/register` and
  `GET /api/v1/fleet` require a bearer. A live runner refresh
  checks liveness and the node bearer under one write lock, so an
  Operator token cannot take the id over. Token comparison is
  constant-time. `runner server` defaults to `127.0.0.1:8080` and
  prints a fleet bearer.
- **Egress**: `EgressGuard::require_live_enforcement` makes strict
  runs and MCP `exec_command` refuse canary mode. A strict
  `NetworkProfile` counts as filtering. `resolve_exec_app_path`
  scopes Windows WFP rules to the child executable and never
  returns a `\\?\` path, so coordinator loopback callbacks stay
  reachable.
- **Sandbox isolation**: Landlock grants the workspace plus a
  private `tmp` directory (`0700`) and denies host `/tmp` and
  `/var/tmp`. Job roots and workspaces use mode `0700`. Host
  UID/GID are captured before `unshare` so the 1:1 mapping
  succeeds and Landlock applies. Captured stdout is bounded at
  1 MiB+1, with kill and reap on overflow. `TMPDIR`, `TMP`, and
  `TEMP` are scrubbed case-insensitively.
- **Secret proxy**: `guard_connect_sni` reads the ClientHello in
  bounded chunks, leaves trailing bytes for the tunnel relay, and
  enforces `tunnel_max_bytes` before forwarding the hello upstream.
- **Supply chain and docs**: CI pins the dependency auditor at
  0.19.9 and the checksum-verified toolchain bootstrap at 1.28.2.
  `install.ps1` pins the default release and verifies the staged
  SHA-256 before the atomic replace. Install and security docs
  name the 2.32.0 release.
- **Test reliability**: vsock and machine-runtime tests connect
  with a deadline retry instead of `.exists()` then `connect()`.
  The proxy-bridge shutdown test reads EOF or a reset on the open
  client instead of reconnecting to a freed ephemeral port.

## [2.31.0] - 2026-12-29

Candidates Z through AI1, plus the cross-OS proxy and Windows
guard fixes that landed after v2.30.0.

- **Candidate Z (`Z1`–`Z3`)**: Landlock LSM, default-deny
  seccomp-bpf, `MS_PRIVATE` and `close_range`, sparse
  `SEEK_HOLE` reclaim, overlayfs/idmap/erofs helpers, doctor
  9p/ReFS facts, and OS-locked `DaemonLock` mutual exclusion.
- **Candidate AA (`AA1`–`AA3`)**: FastCDC chunker, deduplicated
  chunk CAS, streaming recipe reassembly, S3-FIFO eviction,
  CRC32 append-ahead WAL with index/dir fsync, and fork-trust
  `Scope` isolation with a non-redirect peer probe.
- **Candidate AB (`AB1`–`AB3`)**: hashed CSP security headers,
  pure-DOM dashboard reconciliation, air-gapped Fetch-SSE web
  PTY console over `MuxSession`, virtual-display PNG tiles, RFB
  guard, accessibility, and arbitration lock.
- **Candidate AC (`AC1`–`AC3`)**: `StunCandidateFilter` SSRF
  guard, staggered `race_candidates` dialer, DPLPMTUD, zero-drop
  tunnel roaming, relay continuity, hardened inhibitors,
  sub-50ms AFK restore, and Windows/macOS power and thermal
  guards.
- **Candidate AD (`AD1`–`AD3`)**: asymmetric `EnvelopeVerifier`,
  short-lived X.509 leaf check, Merkle proofs, volatile-wiped
  `SecretString`, MCP phased concurrency, and Retry-After pacing
  with Completion > Claim > Trace > Poll lanes.
- **Candidate AE (`AE1`–`AE3`)**: bounded `ExecutableFileBusy`
  spawn retry, `ExponentialHistogram`, bounded OTLP queue,
  persistent statistical flakes, resctrl QoS helpers, memory
  pressure parity, hypervisor probes, and cross-OS flake PSI /
  OTLP overflow unit tests.
- **Candidate AF (`AF1`–`AF4`)**: declarative per-sandbox egress
  policies and CIDR/domain enforcement, zero-secret loopback
  HTTP/CONNECT placeholder proxy, egress and proxy wiring with
  macOS parity, `NO_PROXY` and secret-env scrubbing, lingering
  close, and a loopback proxy benchmark suite.
- **Candidate AG (`AG1`–`AG3`)**: buffered 4 KiB header reads,
  interim 1xx handling, CONNECT idle/lifetime/byte caps,
  shutdown cancellation, integer-only `ProxyStatsSnapshot`, UDS
  and `<uds>_5001` vsock seam, non-decrypting TLS ClientHello
  SNI guard, and a measured 7.3x proxy throughput gain from
  2,693 to 19,744 ops/sec.
- **Candidate AH (`AH1`–`AH2`)**: pure-std in-guest
  `proxy_bridge`, MicroVm driver wiring to `serve_vsock_proxy`,
  and redacted integer-only teardown stats. Container-tier
  secret bindings and Windows MicroVm proxying still fail
  closed. End-to-end MicroVm proxying is verified via hermetic
  UDS seam tests without live KVM execution in CI.
- **Candidate AI (`AI1`)**: sixth deterministic fuzz driver
  `secret_proxy_and_tls_sni` and curated corpus replay.
- **Cross-OS follow-ups**: Windows cfg cleanup, macOS `SUN_LEN`
  socket paths, Windows MicroVm proxy-guard Clippy, and profile
  validation before the Windows platform refusal.

## [2.30.0] - 2026-12-16

Candidate X (Parts 1–3, `X1`–`X5`), Candidate L + Y, and 19
security and infrastructure hardening releases.

- **Candidate X (Parts 1–3, `X1`–`X5`)**: Host memory
  topology/NUMA/PSI/cgroup caps (`X1`), sleep-proof `mux/v1` PTY
  broker (`X2`), OCI hardlink-preserving CoW + pinned registry +
  resumable pulls + `PinLease` (`X3`), fencing HA coordinator +
  object store (`X4`), and `userfaultfd` lazy snapshots +
  `NetworkProfile` zero-trust egress parity across nftables, eBPF,
  Seatbelt, and WFP (`X5`), plus `runner machine port`, `runner
  memory-probe`, `doctor --storage-json`, `/api/v1/hardware`, and
  live HA dashboard telemetry.
- **Candidate L + Y (`33b11cb`, `aa36dad`)**: Commercial 5-PC cap
  + `has_feature()` gates + Win/WSL2 unified `host_id` dedup +
  locked escrow, operator TUI sanitization + `StatusProbeCache`,
  locked/bounded/rotatable `O_NOFOLLOW` `audit.rs` + chunk-boundary
  `StreamingRedactor` + vectorized `RingBuffer`, signature-first
  RFC 8725 `LicenseVerifier` + lexer-accurate boundary checks, and
  measurement-clean `runner bench` with `IQR`/`MAD`/Mann–Whitney U
  regression checks.
- **19 Security & Infrastructure Hardening Releases (`S, B1, F, G,
  C, A, H, M, N, O, P, Q, R, T, U, V, W, X, Y2`,
  `33b11cb..558d562`)**: Hermetic bootstrap + IMDSv2 (`B1`),
  streamed snapshot integrity (`S`), preemption billing closure +
  DRF placement (`F`), forge replay/ETag/same-origin pagination/path
  validation (`G`), streaming CAS + federation pinning (`C`), OIDC
  nonce/PKCE + constant-time bearer + `0o600` atomic tenants (`A`),
  bounded MCP stdio + container env/mount guards (`H`), hardened
  mirror env + pool locking (`M`), bounded IPC/vsock/guest framing
  + symlink-safe binds + registry timeouts (`N`, `O`), HA
  no-redirect/bounded-body/`0o600` state guards (`P`), `O_NOFOLLOW`
  device-flow/credential/worker hardening (`Q`), OCI/JIT link and
  redirect guards (`R`), atomic MCP install/PID/policy loading
  (`T`), guarded config/`git_credential`/hook atomic IO (`U`),
  no-redirect/secret-scrubbed cloud HTTP across webhook, GCP,
  Azure, Hetzner, DigitalOcean, and Render (`V`, `W`), `O_NOFOLLOW`
  atomic machine/bench persistence + systemd unit guards (`X`), and
  symlink-safe image prune/`init`/browser URL guards (`Y2`).

## [2.29.0] - 2026-12-14

Candidate W, Phases 1–4 plus audit closure: hardware-aware
placement, live MicroVM attach, and enterprise hardware
telemetry end to end.

- Phase 1: extended CPU topology (`CoreClass` P/E/LP-E split,
  L3/NUMA locality, float-ratio `compute_units`), GPU hardware
  slice inventory (`count_gpu_slices_from` with primary-card
  DRM filter, MIG/AMD/Xe, `best-fit` slice planner, strict
  gating), `dmem`/cache-QoS sensing, and off-Unix CDI device
  refusal.
- Phase 2: lockstep bidirectional `PtyStream` over guest UDS
  (`stream_stdin`, byte-wise stdin pump, end-marker reuse,
  PID-1-gated orphan reaping, pre-spawn MicroVM pin validation
  + reap).
- Phase 3: `[sandbox.machines]` CPU-template/vCPU-pin/
  strict-slice knobs (`boot_forked_microvm`),
  `select_pinned_cpus` & `validate_or_plan_gpu_slice`, OCI
  cpuset/`period` bundle keys, post-start cgroup placement
  (`cpuset`, low-latency `10ms` `cpu.max`, `PR_SCHED_CORE`,
  `dmem`), and live streaming `runner machine attach` for
  MicroVMs over `PtyStream` + cancellable `FdPollReader` +
  `SIGWINCH` forwarding.
- Phase 4: `runner doctor` hardware-slicing report, fleet
  `compute_units`/`gpu_slice_count` telemetry (preserved across
  HA `export_snapshot -> restore_snapshot`), authenticated
  `GET /api/v1/hardware` + `/api/v1/stream` `"hardware"` leg,
  and live Host Hardware & ComputeUnits dashboard panel.

## [2.28.0] - 2026-12-14

Candidate V, Phases 1–4: persistent machines go multi-backend end
to end — guest execution, container lifecycle, CLI/MCP parity,
and enterprise command execution.

- Phase 1: guest PTY + timeout process-group kill (backgrounded
  grandchildren never hang the pump), service supervisor
  introspection, and persistent vsock streams with
  `exec_in_microvm_session`.
- Phase 2: persistent container lifecycle (`Start` through the
  persistent OCI starter with a metadata-only fallback) and
  container exec with record env, limits, GPUs, and the service
  gate.
- Phase 3: multi-backend `runner machine exec`/`attach`/`control`
  (endpoint or interactive-shell attach on Unix TTYs) with MCP
  `machine_exec`/`machine_control` runtime parity; all 20 tool
  input schemas frozen.
- Phase 4: enterprise `POST /api/v1/machines/:name/exec`
  (409/400/502 mapping, timeouts as data), runtime-backed
  control route, PID-liveness sweeps on list/quota/SSE legs, and
  an operator-gated dashboard exec action.

## [2.27.0] - 2026-12-13

Candidate U, Phases 1–5: persistent machines, multi-tenant
control plane, and universal GPU.

- Part 1 (Phases 1–2): persistent named `MachineStore` slots
  with monotonic `vsock_cid`, Firecracker mid-run live fork
  (`live_fork_snapshot`, guaranteed source resume, fresh
  CSPRNG + hostname), `RootMode`
  (`unprivileged`/`userns-root`/`guest-root`), `WorkloadProfile`
  (`agent-workspace`, `cuda-dev`, `llm-inference`,
  `media-pipeline`, `nested-docker`), and opt-in
  `runner-guest-agent --persistent` service supervisor loop.
- Phase 3: `runner machine` CLI
  (`create`/`fork`/`exec`/`start`/`pause`/`resume`/`stop`/`rm`/`ls`/`inspect`/`attach`),
  `AgentHarnessPreset` (`claude-code`, `codex`, `opencode`,
  `muse-cli`), `machines` doctor check, daemon IPC `machine_*`
  handlers, 4 frozen MCP `machine_*` tools (`20` tools total),
  locked schema/CLI-JSON docs, plus the Windows 8 MiB
  dispatcher stack headroom fix (`72033f4`).
- Phase 4: multi-tenant control plane (`TenantStore` with
  SHA-256 hashed API keys, constant-time compare, single-use
  expiring enrollment tokens, atomic store-locked tenant quota
  + fork profile checks), RBAC/HA-fenced tenant & machine
  endpoints, SSE non-secret projection, and role-gated
  dashboard panels.
- Phase 5: universal PCI/DRM GPU discovery
  (`DeviceId::Generic` for Intel + future `pci-<hex>` vendors,
  `mem_info_vram_*` + Intel `lmem_total`/`lmem_used` sysfs
  fallback, `ONEAPI_DEVICE_SELECTOR` + `ZE_AFFINITY_MASK`),
  expanded GPU SKUs (`gb200`, `mi325x`, `max-1550`,
  `generic-<vendor>`), and validated vendor-agnostic CDI kind
  matching (`<vendor>/(gpu|mig|accel)` +
  `gpu.intel.com/{i915,xe}` in deterministic scan order while
  preserving fail-closed node/mount/env/hook gates).

## [2.26.0] - 2026-12-12

Candidate T, Phases 1–4: multi-forge GPU parity and cloud
auto-join.

- Phase 1: GitLab `tags` / Bitbucket `labels` route through the
  shared forge placement helper (`parse_job_requirements`,
  best-fit/WAN/cloud routing, atomic GPU holds with device pins);
  unplaceable claims fail closed instead of running anywhere.
- Phase 2: opt-in `[cloud.bootstrap]` renders cloud-init
  user-data on every provision (coordinator URL, WireGuard
  pubkey, release pin, idle shutdown, validated labels).
- Phase 3: HTTP HA (`HttpHaBackend` CAS + fencing) with gated
  lease-expiry migration and audited lease/proxy console panels.
- Phase 4: live `wan_peers` / `cloud_nodes` status arrays,
  non-draining IPC policy checks, and lease-aware supervisor
  failover.

## [2.25.0] - 2026-12-12

Candidate S, Phases 1–4: resource-aware best-fit routing and GPU
elasticity.

- Phase 1: NVML GPU product-name/SKU sensing and universal
  lowest-qualifying (best-fit) scheduling across VRAM, vCPU, and
  RAM.
- Phase 2: explicit overrides — `gpu-<sku>`, `policy-*`, and
  `node-<id>` labels plus CLI, config, and MCP selection controls
  with telemetry.
- Phase 3: atomic `gpu-count-N` multi-GPU single-job pinning
  (`CUDA_VISIBLE_DEVICES=0,1,...`) and a fail-closed
  `nvidia-cdi-hook` `createContainer` allowlist wired to OCI
  `hooks.createContainer`.
- Phase 4: opt-in `CloudGpu` cloud GPU bursting across AWS, GCP,
  Azure, and webhook providers with `allow_gpu_burst` defaulting to
  `false`, `max_gpu_hourly_rate_usd` caps, fail-closed `gpu-<sku>`
  pins, and real-rate `SpendLedger` accounting.

## [2.24.0] - 2026-12-12

Candidate R, Waves 1–3, plus the supply-chain lock refresh and the
Windows loopback stub fix.

- Wave 1: fail-closed `config.toml` and `fleet-policy.toml`, UTF-8
  redaction on char boundaries, GitLab and Bitbucket secret scrubbing,
  shared `StoreLock` ledgers, Linux `--user --uninstall`, and
  `can_sandbox()`.
- Wave 2: automated Active/Standby HA lease renewal and serving
  fencing, `[sandbox] untrusted_strict = true` with
  fork/`pull_request_target` attestation, worker archive SHA-256
  verification, SHA-pinned GitHub Actions and SLSA Build L2 provenance,
  `LicenseClaims.max_nodes`, persistent invite nonces, and relay rate
  limiting.
- Wave 3: live Prometheus histograms and `/metrics`, a shared OTLP
  client and dispatch spans, CAS read and snapshot-manifest SHA-256
  checks with `trust_scoped`, MicroVM `RNDRESEEDCRNG` and ephemeral
  hostnames, cgroup `memory.max`/`cpu.max` with slice PSI fallback,
  `docs/operations.md`, `docs/BENCHMARKS.md`, and `runner bench`.
- `Cargo.lock` moves `serde` 1.0.230, `serde_json` 1.0.157, and
  `pin-project-lite` 0.2.19 off yanked and advisory-failing versions.
- The GitHub webhook loopback stub is a blocking multi-request server
  so native Windows no longer races a non-blocking `TcpListener`.

## [2.23.0] - 2026-12-05

Candidates L through Q, plus the Windows CI fixes, shipped in this tag.

- Candidate L Phase 1–3: sensitive-mount and whiteout containment,
  mapped-v6 egress parity, traced mount admission, and
  resource-exhaustion / credential-hygiene limits (`pids.max`,
  streaming aborts, ZIP preflight, token file mode).
- Candidate L Phase 4: MCP `throttle_runner` rejects a
  `duration_minutes` that overflows `u64` or the reservation cap
  (`-32602`) instead of aborting, and Actions cache `Content-Range`
  rejects an overflowing span (400) or a span over 32 MiB (413)
  before streaming. `tests/test_fuzz_corpus.rs` replays `fuzz/corpus/`
  and 2_000 SplitMix64 mutations on stable. `fuzz/` is an isolated
  workspace ready for `cargo +nightly fuzz` (see `SECURITY.md`).
- Candidate L Phase 5: `SECURITY.md` records reporting, the tier
  boundaries, and the Phase 4 overflows.
- Candidate J Phase 1–2: capability routing, VRAM telemetry, donor
  caps, Linux OCI CDI GPU isolation, and bounded `/dev/kvm`.
- Candidate J Phase 3: `runner exec --driver container` accepts
  repeatable `--gpu` and `--kvm`, and `--strict` fails closed on
  device verification. CDI spec-level edits apply once per selected
  spec.
- Candidate J Phase 3: joiners that cannot finish a UDP handshake
  fall back to a coordinator-hosted HTTP relay of the same Noise
  datagrams (`[mesh] relay_listen` / `[mesh] relay_url`).
- Candidate M Phase 1: `[sandbox.microvm]` captures a golden
  Firecracker snapshot before any user command and restores it
  from a per-VM CoW rootfs and memory file. A failed capture or
  load cold-boots the job.
- Candidate M Phase 2: `[sandbox.mirrors]` warms a bare git mirror
  and a self-contained checkout for the queued `owner/repo`. Auth
  tokens stay in the child environment, hooks are disabled, and a
  slow or failed fetch does not block JIT mint.
- Candidate M Phase 3: `[sandbox.workspaces]` keeps a small pool of
  CoW checkouts. A sandboxed job claims one, or clones the mirror
  baseline, and falls open to a cold workspace. The child keeps
  those files instead of hiding them under an empty tmpfs.
- Candidate N Phase 1: Windows Tier-2 confinement uses an
  AppContainer profile, or a RestrictedToken when that profile
  cannot be created and the job is not `--strict`. WFP rules keyed
  by `FWPM_CONDITION_ALE_PACKAGE_ID` cover descendant images.
  `RUNNER_TOOL_CACHE` is injected into local, peer, and sandbox
  launches, and `runner doctor` reports the directory.
- Candidate N Phase 2: burst drivers for Hetzner, AWS EC2 Spot
  (SigV4), GCP, and Azure Spot with optional Flexible VMSS
  attachment, plus a generic webhook signed with HMAC-SHA256.
  Air-gapped mode and the monthly spend cap are checked before
  any provider call.
- Candidate O Phase 1: zero-dependency OTLP traces and a
  Prometheus `/metrics` endpoint. Export stays off unless an
  endpoint is configured; `/metrics` is on for Viewer auth.
- Candidate O Phase 2: `runner audit attest` and
  `verify-statement` sign and check HMAC-SHA256 in-toto/SLSA
  provenance. The cache proxy stores and serves scoped objects
  at `/cas/:sha256`.
- Candidate O Phase 3: a bounded flake tracker (128 jobs, 32
  samples each) and the `get_flake_bisect` MCP bundle (score,
  bisect revisions, redacted logs, sandbox verdict, host pressure).
- Windows OCI unpack stores symlink targets with backslashes
  before `symlink_dir` / `symlink_file`, so a planted `hop/../`
  body resolves on NTFS.
- Candidate P Phase 1: fenced Active/Standby HA. A monotonic term
  rejects a stale primary, and a standby hydrates the runner table
  without bearer tokens. `[ha]` stays off until enabled.
- Candidate P Phase 2: per-tenant job and USD quotas (`0` means
  unlimited) and a chargeback ledger with JSON and CSV export.
  `GET /api/v1/chargeback` is Viewer+. `runner policy chargeback`
  prints text, JSON, or CSV.
- Candidate P Phase 3: `runner bench` times cow clone, CAS
  throughput, flake tracking, and a 1,024-node HA hydrate. Reports
  are text, JSON, or Markdown.
- Candidate Q Phase 1: offline EdDSA license verification.
  `runner license activate`, `status`, and `clear` read
  `RUNNER_LICENSE` or the local license file. No phone-home. The
  private minting key is not in the repository.
- Candidate Q Phase 2: `doctor --enterprise` reports a Community
  pass when no license is configured and warns when an explicit
  token is rejected. Boundary tests keep core crates independent
  of `runner-enterprise`.

## [2.12.1] - 2026-11-24

### Fixed

- Supply-chain CI audit triage: mark every workspace crate
  `publish = false` (inherited from `[workspace.package]`) so
  `cargo deny`'s `private.ignore` honors the commercial
  source-available licensing (license-file manifests otherwise
  report `unlicensed`). No code or test changes.

## v2.12.0 — 2026-11-24

- Phase 1: Swarm session protocol and shared resource pool
  (`SwarmSession`/`SwarmAgent`/`SwarmPool`): MCP
  `register_swarm_agent`/`leave_swarm` tools (14-tool contract),
  host-ceiling capacity pooling with leases, duplicate rejection,
  and atomic concurrent registration.
- Phase 2: Dynamic preemption and cross-agent budget sharing:
  instant 0ms capacity handover with FIFO wait queue,
  intra-swarm priority preemption (higher displaces lower,
  equals queue), aggregated core-hour/dollar spend ledger with
  `[swarm]` cap enforcement (`BudgetExceeded` → `-32602`).
- Phase 3: Concurrent multi-tier dispatch and swarm event bus:
  per-agent job dispatch across process/container/microVM tiers
  (draws capped at the agent slice), holderless membership with
  high-priority join, and a non-blocking broadcast bus
  (`status_changed`, `capacity_yielded`, `agent_preempted`,
  `budget_updated`) plus Active → Draining → Terminated
  lifecycle transitions.
- Phase 4: CLI surface and doctor integration: `runner swarm
  list` (status, members, pool usage, spend vs cap) and `runner
  swarm kill` (terminate, reclaim slices, abandon jobs) over
  daemon IPC, `swarm`/`swarm-events` doctor checks, and a 1,024
  member-per-swarm safety ceiling.
- License transition: MIT → The Runner Commercial
  Source-Available License v1.0 (`LICENSE`, `license-file`
  workspace metadata).

## [2.11.1] - 2026-11-23

### Fixed

- Fixed container-absolute symlink resolution on native Windows
  (`resolve_link_target`) by inspecting raw layer bytes instead
  of host-specific path traits, ensuring clean unpack across
  Windows-MSVC and Windows-GNU targets.

## v2.11.0 — 2026-11-23

- Phase 1: Pure-Rust HTTPS registry client: `OciReference`
  parsing (Docker Hub defaulting, custom hosts, tag/digest pins),
  Bearer challenge negotiation with single-token caching,
  multi-arch index resolution to the Linux host platform, and the
  `localhost` HTTP exception.
- Phase 2: Content-addressed layer cache with a streaming
  downloader: misses fetch through a 15s idle watchdog, SHA-256
  is verified in flight, exact-size hits skip the network, and
  per-image manifest records bind references to resolutions.
- Phase 3: Safe layer unpacker: dual-layer tar-slip defense
  (lexical + canonical `ensure_within`), OCI whiteout and opaque
  directory resolution, rootfs-relative absolute-symlink
  rewriting, and a 10GB cumulative anti-zip-bomb budget.
- Phase 4: Seamless auto-pull on `runner exec --driver container`
  (validate → probe → pull → assemble → unpack → spawn), the
  `runner image pull/list/prune` CLI, `[sandbox.container]`
  `cache_dir`/`auto_pull` config, and platform-aware install
  guidance in `runner doctor` across Linux, macOS, native
  Windows NT, and WSL2.

## [2.10.1] - 2026-11-23

### Fixed

- Fix Windows-only clippy lints in the OCI container tier:
  `#[cfg(unix)]` on `TIMEOUT_GRACE` (dead code where the SIGTERM
  escalation path does not compile) and a platform-split
  `has_exec_bit` helper replacing the cfg-collapsed branch in
  `is_runnable` (`needless_bool`). Clean `-D warnings` clippy on
  Windows-MSVC, Windows-GNU, macOS, and Linux.

## v2.10.0 — 2026-11-23

- Phase 1: Tier-3 OCI container sandbox (`SandboxDriver::Container`):
  host runtime auto-detection (`crun`, `runc`, `youki`, `podman`,
  `docker`, in order), `[sandbox.container]` config, and typed
  v1.0.2 bundle generation with cgroup v2 limits.
- Phase 2: Rootless container lifecycle: ephemeral bundle assembly,
  runtime invocation, async stdio streaming with a 32KB tail ring,
  timeout escalation (SIGTERM → grace → `kill KILL` → SIGKILL over
  a fresh process group), and RAII teardown (`delete --force` +
  bundle scrub on every path).
- Phase 3: Mount boundaries (`/home` host sources fail closed) and
  network egress integration (`EgressGuard` across the lifecycle,
  loopback-only offline mode, cryptographic workspace scrubbing).
- Phase 4: CLI wire-up (`--image`, `--no-network`, repeatable `-v`),
  `runner doctor` runtime probe, `[sandbox.container]` profile
  layering, and `exec_command` MCP expansion (driver/image/
  no_network/volumes with captured execution).

## v2.9.0 — 2026-11-23

- Phase 1: Continuous background mDNS peer table
  (`MdnsCachePeerTable`) with heartbeat TTL, dedup, self-exclusion,
  and 0ms snapshot resolution on cache misses.
- Phase 2: Concurrent scatter-gather peer queries (`JoinSet`
  fan-out): first-responder streaming, immediate loser
  cancellation, deterministic fail-open fall-through.
- Phase 3: High-throughput `BufWriter` chunk streaming, 15s idle
  chunk watchdog, 60s + 1s/10MB transfer ceiling, and in-flight
  SHA-256 digest verification against advertised digests.
- Phase 4: Donor cache governance (`[cache.federation]`
  concurrency semaphore, 429 throttling, 403 disabled-serving
  protection) and the `runner cache peers` inspection CLI.

## v2.8.0 — 2026-11-23

- Phase 1: macOS Seatbelt network egress verbs (`(deny
  network-outbound)` baseline, UDP 53, TCP 443, `localhost:*`,
  mDNSResponder unix sockets) with pre-exec profile wiring.
- Phase 2: Native Windows per-job WFP app scoping
  (`FWPM_CONDITION_ALE_APP_ID`, RAII `AppIdBlob`,
  `EgressGuard::acquire_scoped`, fail-secure fallback on resolve
  failure).
- Phase 3: Linux privileged nftables egress attachment (ephemeral
  table probing, pre-flight `--check`, crash-recovery sweeper,
  RAII drop, unprivileged canary degradation).
- Phase 4: Configurable reservation limits & pricing
  (`rate_host_core_hour_usd`, `ReservationLimitsConfig`, MCP
  `-32602` ceilings enforcement).

## v2.7.0 — 2026-11-23

- Phase 1: Canonical v2 `ReservationRequest` envelope with
  backward-compatible normalization (v2 fields win), checked
  arithmetic overflow fix, and greedy all-or-nothing preemption
  selector.
- Phase 2: Governor preemption execution
  (`SupervisorState::preempt_for`) with victim eviction, continuous
  batch slot clamping (`clamp_slots_for_reserved`), and the additive
  `"preempted"` response.
- Phase 3: Spend-ledger integration (`ReservationSpendLedger` at
  `~/.runner/reservation_spend.json`), atomic budget checking and
  rollback under the write lock, opt-in `[reservations]`
  monthly_spend_cap_usd, and SHA-256 audit logging.
- Phase 4: Watchdog auto-reap reconciliation (`prune_expired` →
  `on_released`) with non-blocking accounting IO, natural expiry
  audit logging, and instant headroom reclamation on the next tick.

## [2.6.1] - 2026-11-22

- Fix Windows CI triage: `WfpEngineSession` is `Send` (owned engine
  handle, no thread affinity) so the supervised worker future keeps
  its `Send` bound; compile-time regression test included.
- Fix supply-chain audit: bump `url` 2.5.8 → 2.5.9 for
  RUSTSEC-2026-0592 (`Url::origin()` stack overflow on nested
  `blob:` URLs).
- Fix Windows target clippy: cfg-gate egress-guard test imports
  (`EgressFilterProgram`, `Duration`) to their consuming platforms.

## v2.6.0 — 2026-11-22

- Windows Filtering Platform egress: dynamic engine session
  (`FWPM_SESSION_FLAG_DYNAMIC`) with 11 ALE connect filters — drop
  RFC 1918, link-local/metadata, and ULA; allow only UDP 53 and TCP
  443; default drop. Zero new crates, user-mode APIs only.
- Three-way egress parity suite: 210 vectors proving identical
  verdicts across WFP arbitration, executed eBPF bytecode, and the
  shared network contract.
- eBPF correctness fixes: 32-bit `AND32`/`JEQ32` range compares
  (64-bit JEQ sign-extension failed open on 172.16/12, 192.168/16,
  and 169.254/16) and IPv6 extension-header walk next-header order.
- `EgressGuard` lifecycle integration: job-scoped enforcement held
  across worker execution with fail-closed canary verification
  (`[security] network_egress_filtering`, default on).

## v2.5.0 — 2026-11-22

- MicroVM Hardware Resilience: vsock write-shutdown drain, 50ms
  epoll pause, PID 1 clean poweroff, guest serial console capture
  on test failure.
- Cross-Platform Power & Lid Interception: Linux logind D-Bus /
  ACPI, macOS IOKit, native Windows message window.
- Pre-Sleep Quiesce: Sleep-drain latch, cache index disk flush,
  audit log task.
- Post-Resume Reconciliation & Clamshell Mode: Clock skew reporting
  for >= 60s gaps, `[power] prevent_sleep_on_ac`, cross-platform
  `WakeLockGuard`.

## [2.4.1] - 2026-11-22

- Fix Windows named-pipe DACLs: pipes live in NPFS, so the
  security APIs classify them as file objects — `SE_KERNEL_OBJECT`
  failed with `ERROR_BAD_PATHNAME` (161). Both the bind-time stamp
  and the read-back now use `SE_FILE_OBJECT`.
- Fix pipe-DACL verification race: the DACL read retries while the
  accept loop starts listening (`ERROR_PIPE_BUSY`), instead of
  racing the first `serve()` poll.

## [2.4.0] - 2026-11-22

- **Strict Everywhere & macOS Parity**: Full-chain `--strict`
  threading, fail-closed pre-JIT worker refusal, Tier-2 Apple
  Seatbelt confinement for macOS coordinator/captured jobs via
  `can_sandbox()`, wired `cmd_exec_microvm.with_strict()`.
- **Windows Access Security (0600 Parity)**: Owner-only DACLs for
  secrets files (`env`, `config.toml`) and Named Pipe IPC
  (`\\.\pipe\runner-*`) via `winacl.rs` using
  `PROTECTED_DACL_SECURITY_INFORMATION`.
- **Daemon Double-Start Prevention**: `check_double_start()`
  liveness probe prevents socket/pidfile hijacking, auto-reaping
  dead stale PID files.
- **MCP Offline Spend Safety**: Shared choke point in
  `request_cloud_with` enforces monthly cloud spend limits against
  the local ledger even when daemon is offline.
- **Tamper-Evident Audit Trail Activation**: Live `AuditLog::append`
  across operational lifecycle events; cross-platform
  `default_audit_path()` for native Windows
  (`%APPDATA%\runner\audit.jsonl`); `runner doctor --enterprise`
  passing with intact SHA-256 chain.

## v2.3.0 — 2026-11-21

- Strict sandbox mode: `--strict` (or `sandbox.strict`, or
  `RUNNER_STRICT=1`) fails closed with exit 1 instead of running
  unsandboxed when Tier-2 is unavailable or disabled.
- `runner exec --strict` refuses up front; `runner start --strict`
  refuses to boot without Tier-2; `runner doctor --strict`
  escalates `userns`/`ebpf`/`cgroupsv2` warnings to failures.
- macOS Tier-2 gap fix: local execution detects Seatbelt via
  `probe_seatbelt` instead of the Linux-only userns probe.

## v2.2.0 — 2026-11-21

- Windows hardening: real multi-core topology via `GetSystemInfo` +
  `GetLogicalProcessorInformationEx` (donor slots no longer clamp
  to 1); daemon IPC over named pipes (`\\.\pipe\runner-*`) with a
  pipe-aware doctor probe.
- Native `runner stop` on Windows (`TerminateProcess` plus a
  `%LOCALAPPDATA%` pidfile) and live `runner top` frames (system
  CPU/memory via `GetSystemTimes` / `GlobalMemoryStatusEx`,
  console `q` quit, Ctrl-C signals).

## v2.1.0 — 2026-11-21

- Tier-1 dispatch verified end to end on live KVM: host listens on
  `<uds>_<port>` per the Firecracker vsock contract; musl-static
  guest agent runs as guest `/init` with a busybox `/bin/echo`.
- Live harness executes in-guest and asserts exit 0 (was fail-closed
  only); Firecracker floor is v1.18.0 (v1.7.0 skips virtio-mmio on
  modern kernels).

## v2.0.1 — 2026-11-21

- Fix Firecracker API client hang: frame HTTP responses by headers
  + Content-Length instead of waiting for EOF (the server answers
  keep-alive and never closes). Bounded 30s reads, fail-closed caps.
- Live KVM harness proven green on real hardware for the first time.

## v2.0.0 — 2026-11-21

- Native Windows governor via Job Objects: Win32 pressure sensing
  (`GlobalMemoryStatusEx` + `GetSystemTimes`) feeding the shared
  pressure ladder with Windows `%` bands.
- RAII job manager: post-spawn worker assignment, memory ceilings,
  weight-based CPU control (9/5/1, never-freeze), kill-on-close.
- Supervisor loop runs on Windows (250ms cadence, `ctrl_c`
  shutdown); `runner doctor` reports governor `active (Job Objects)`.
- macOS Tier-1 microVM parked (no nested virt on hosted runners,
  entitlement mandate); Windows track advanced first.

## v1.9.1 — 2026-11-21

- Seatbelt profile allows writes to `/private/tmp`, `/private/var/tmp`,
  and the canonicalized `$TMPDIR` (linker tempfiles and build caches
  no longer fail under Tier-2).
- `runner doctor` Tier-2 verdict reports `active (Seatbelt)` on macOS
  when the facility probe passes, degraded warning otherwise.

## v1.9.0 — 2026-11-21

- macOS Tier-2 sandbox via Apple Seatbelt: `sandbox_init` FFI in the
  `pre_exec` child hook, no entitlements required.
- In-memory job profiles: credentials/config unreadable, writes
  confined to the job workspace, network outbound open.
- Nesting guard (`sandbox_check`) and soft-fail on apply errors;
  `sandbox_init` deprecation documented as future-removal risk.

## v1.8.1 — 2026-11-21

- Native `windows-latest` CI (6th green job): the full hermetic suite now
  runs on real Windows alongside Linux, closing the CI parity gap.
- POSIX-only tests triaged for Windows: per-platform argv pairs in the
  local-exec suite, `#[cfg(unix)]` gates on shell-fixture unit tests,
  platform-aware worker argv/asset assertions.
- `.gitattributes` pins LF checkouts on every platform (CRLF class fix).
- `install.ps1` smoke runs for the first time in CI (native install path).

## v1.8.0 — 2026-11-20

- Native Windows Tier-3 MVP (degraded-but-honest): the workspace
  cross-compiles to `x86_64-pc-windows-gnu` via a MinGW CI job, and
  releases ship `runner-windows-x86_64.exe` (+ sha256). Every
  Linux-only subsystem carries a `cfg(windows)` stub that logs its
  feature name and fails loudly — governor, Tier-2 sandbox, Tier-1
  microVMs, IPC, `top` — while Tier-3 dispatch, mesh transport, and
  STUN work unchanged. New `install.ps1` (no admin), `docs/windows.md`
  native section, platform badge, and per-OS support table.

## v1.7.2 — 2026-11-20

- WSL2 supported path: new `docs/windows.md` (systemd, NAT-vs-mirrored,
  `/home` rule, Vmmem limits), installer preflights that fail closed on
  missing systemd or `/mnt` checkouts, a `wsl2-smoke` CI job on
  `windows-latest`, and a `doctor` WSL identity/readiness check. The
  platform badge claim is now verified instead of asserted.

## v1.7.1 — 2026-11-20

- Supply-chain gates: `deny.toml` policy (duplicate bans, permissive
  licenses, advisories, crates.io-only sources) enforced by a new CI
  step, releases build with `--locked`, and the tokio `full` feature
  shrinks to the 10 actually-used features. Dependencies unified
  where possible (nix 0.31, base64 0.23); the syn 2/3 proc-macro
  split and the base64 ecosystem split stay documented skips.
- eBPF egress hardening: the IPv6 filter walks up to 4 extension
  headers (Hop-by-Hop, Routing, Fragment, Destination Options)
  instead of assuming a fixed 40-byte header, closing the
  header-chaining port-smuggling bypass; non-first fragments and
  unwalkable headers drop. Packet-level tests pin the walk.
- Documentation truth: new `docs/cache-isolation.md`, spec §8/§9
  aligned with the shipped CLI and release history, `// SAFETY:`
  comments on the terminal handling in `top.rs`.

## v1.7.0 — 2026-11-20

- Per-repo cache isolation: the transparent proxy namespaces entries
  by `owner/repo` scope (`/repos/:owner/:repo/_apis/...` routes,
  `(scope, version, key)` store indices), so multi-tenant meshes never
  share or collide dependency caches across repositories. Workers get
  a scoped `ACTIONS_CACHE_URL` on local dispatch and WAN peers (via
  the peer's own loopback proxy); legacy unscoped clients and
  pre-v1.7.0 index rows fall back to a `global` namespace with no
  wipe. Federation imports only the requesting scope.
- WAN wire note: `JobOffer` gains an optional `repo` slug — old peers
  reject v1.7.0 offers (same one-directional pattern as v1.6.0), with
  safe same-tick fallback; upgrade peers first.
- Doctor NAT diagnostics: `runner doctor` reports the STUN reflexive
  address and NAT class (`direct`/`cone`/`symmetric`) in text and
  `--format json`, warning (never failing) when offline or symmetric.

## v1.6.0 — 2026-11-20

- NAT traversal for WAN peers: friends-and-family donors behind home
  routers federate with no public IPs or port forwarding. The
  coordinator routes via the observed announce source (the NAT binding
  the announce itself opened — valid through symmetric NAT), prefers
  same-subnet LAN candidates, and hole-punches with the WireGuard
  handshake itself; a new encrypted `JoinAccept` confirms acceptance.
- Zero-dependency RFC 5389 STUN client (`mesh::stun`): reflexive
  discovery over the shared transport socket (pump intercepts
  responses by shape + transaction id), `[mesh] stun_servers`
  (default Google + Cloudflare, empty list disables), a log-only
  symmetric heuristic, and a one-shot `runner join` NAT diagnostic.
- Wire compat is one-directional: v1.6.0 coordinators serve older
  peers, but older coordinators reject v1.6.0 announces — upgrade
  coordinators first. Hermetic `test_mesh_stun` (mock STUN + cone /
  symmetric NAT simulation) is the CI gate.

## v1.5.0 — 2026-11-20

- macOS Apple Silicon port (spec §3.5): the workspace compiles for
  `aarch64`/`x86_64-apple-darwin` (Linux-only namespaces + eBPF
  probes cfg-gated with graceful fallbacks; no dependency changes).
- Darwin QoS pinning (`governor::darwin`): worker children background
  themselves via `setpriority(PRIO_DARWIN_BG)` + pthread QoS FFI
  (`QOS_CLASS_BACKGROUND`, SDK-verified) through a mockable seam, so
  XNU schedules CI onto Efficiency cores; slots from
  `available_parallelism` + `sysconf` memory.
- Installer macOS support: Apple Silicon detection (Intel refused),
  `runner-darwin-arm64.tar.gz` asset, `com.runner.coordinator.plist`
  launchd agent/daemon with `load`/`unload` lifecycle and uninstall
  parity; CI + release matrices gain `macos-latest`, with a live
  Darwin syscall test job.
- `docs/macos.md`: design, install, and the v1 limitation list (no
  mac sandbox isolation, pressure feedback, AFK/thermal guards).

## v1.4.0 — 2026-11-20

- WAN peer WireGuard execution transport: the coordinator dispatches
  jobs to `active` trusted peers over Noise-encrypted UDP (no TUN, no
  privileges), with join-announce onboarding, offer/accept handshake,
  result reporting, and lease expiry with same-tick cloud/Wait
  fallback. `runner join` takes `--coordinator` + `--coordinator-pubkey`;
  `[mesh] peer_port` gates the listener (default off).
- Two-sided donor protection: routing checks caps, label minimums
  (`cpu-N`/`ram-Ngb`), and per-peer load; peers re-validate caps and
  slots, execute in their cgroup slice, and never receive the
  coordinator's LAN cache endpoint.
- `docs/wan-federation.md`: protocol, donor model, NAT limits.
  Loopback `test_wan_dispatch` (incl. a full coordinator-loop run
  against a stub GitHub API) is the CI gate; no multi-machine
  network needed.

## v1.3.1 — 2026-11-20

- Zero-flake hardening: `execute_process` retries transient spawn errors
  once (10ms backoff), covering the observed `pre_exec` unshare-race
  ENOENT plus EAGAIN/ENOMEM/EBUSY/ETXTBSY; genuine failures surface
  unchanged. Stress: 20/20 process-tier runs green.
- Zero doc warnings: fixed the `agent.rs` redundant doc link and set
  `doc = false` on the `runner` binary target (bin/lib filename
  collision); `cargo doc --workspace --no-deps` is clean.
- Opt-in live-KVM harness: `live_kvm_boot_dispatch_and_shutdown` runs a
  real Firecracker boot → dispatch → shutdown behind `RUNNER_LIVE_KVM=1`
  (plus kernel/rootfs/firecracker inputs); skips silently in standard CI.

## v1.3.0 — 2026-11-20

- Tier-1 MicroVM guest dispatch: the engine boots the guest, serves one
  exec session over vsock to the in-guest agent, streams its stdio, and
  tears the VM down (`runner exec --driver microvm` runs workloads now).
- New `runner-guest-agent` crate (blocking std, zero non-workspace deps):
  shared NDJSON protocol (`ExecRequest`/`ExecChunk`/`ExecResult`, base64
  stdio), raw-libc vsock dial, timeout kills with exit `124`, plus a
  `--uds` loopback seam for testing without vsock.
- Host dispatcher rejects oversized lines, unknown streams, and bad
  base64; the socket file is removed on every path; no-KVM and
  no-image failures stay clean errors with zero host execution.
- `docs/microvm-tier.md`: protocol, rootfs-baking recipe, vsock
  assumptions. Live KVM boots stay manual-only; UDS loopback tests
  (`test_vsock_dispatch`, guest `test_uds_smoke`) are the CI gates.

## v1.2.0 — 2026-11-20

- Real `runner init` onboarding: writes `~/.config/runner/config.toml`
  (0600), merging `--org` / `--repo owner/name` into existing configs
  without touching other sections; stores `--token` via the 0600 env
  store (never printed); seeds the cache dir; prints next steps.
- Fail-closed: unparsable configs and malformed slugs are refused
  before any write; re-runs are idempotent ("already up to date").
- New `RunnerConfig::load_from` / `save_to` path-explicit helpers and
  `tests/test_init.rs` (merge, perms, secrecy, idempotency).

## v1.1.0 — 2026-11-18

- MCP-over-daemon-IPC convergence: state-changing tools and both
  status queries execute against live daemon state over new IPC
  methods (`reserve`, `release`, `drain`, `cloud_capacity`,
  `ci_status`, `fleet_topology`, plus existing `throttle_set`),
  falling back to local state only when the daemon is
  unreachable. Schemas unchanged (freeze holds).
- Zero production panic paths: HMAC signing returns `Result`,
  provider claim/bearer paths bail instead of `expect`, audit
  append returns owned entries, and all three signal sites share
  an `Option`-based wait helper with no `unreachable!`.
- Docs record the single-laptop federation posture (loopback
  seam tests authoritative) and the MCP convergence model.

## v1.0.0 — 2026-11-18

- General Availability. Release workflow executes the built
  binary (`--version` + `doctor` JSON assertion) before
  packaging; CI runs on Ubuntu 22.04 and latest.
- Installer fails closed without a SHA-256 verifier, gains
  `--uninstall`, and exits cleanly on macOS.
- Panic elimination under `panic = "abort"`: per-forge skips on
  missing tokens, eBPF assembler returns `Result`, and signal
  registration degrades to no-signal-handling in containers.
- New `runner throttle --level=<warning|critical|high>
  --duration=<mins>` over a `throttle_set` daemon IPC method.
- README documents the hidden lifecycle/service/compliance
  commands; `cli-json.md` default-format claim corrected.

## v0.9.0 — 2026-11-18

- Hermetic test isolation: `TempDir` paths carry a 64-bit random
  nonce and stale directories are removed before creation.
- New `runner auth status`: per-forge credential presence with
  masked tokens (full values never printed).
- Provider credential rejections now name the rotation command;
  error classifiers covered by unit tests.
- v1.0 schema freeze: `docs/mcp.md` documents all 12 tool
  contracts, `docs/cli-json.md` documents the four JSON CLI
  surfaces, and `tests/test_schema_freeze.rs` pins them.
- ROADMAP carries Shipped v0.8.0, `Next: v0.9.0`, v1.0.0 GA
  criteria, and the post-v1.0 WAN enterprise marking.

## v0.8.0 — 2026-11-18

- `runner doctor` covers cache (proxy reachability, store
  writability, TTL state), workstation guards (temp/power with
  85°C latch note), and AFK (mode + idle-detector presence).
- New checks are Pass/Warn only; MCP `diagnose_system` inherits
  them via the shared `run_all`.
- ROADMAP normalized to reverse-chronological order with a
  v1.0 GA-readiness horizon; README doctor flags documented.
- Release smoke tests pin installer asset naming, checksum flow,
  and version-literal consistency.

## v0.7.0 — 2026-11-18

- AFK Boost wiring: `loginctl` desktop-idle probing (5s throttle on the
  250ms tick) with `auto`/`always`/`never` modes and a configurable
  idle threshold; headless hosts fail safe to Active. Boost state and
  mode surface in `runner status`, IPC snapshot, and MCP `get_ci_status`.
- Background cache TTL sweep: creation-age eviction (`ttl_secs`,
  default 7 days) on an hourly cadence, counters preserved.
- WAN routing fail-closed: jobs route to a peer only while its
  handshake status reads `active`; the dispatch arm falls back to
  cloud burst or wait in the same tick when handoff is unavailable.
- Config reference documents `[governor]` and the new `[cache]` keys.

## v0.6.0 — 2026-11-17

- Workstation guards: thermal throttle at 85°C (trickle weight +
  halved slots, 78°C release) and battery halt (zero slots while
  discharging), with temp/power in status surfaces.
- Cache auth hardening: per-boot random bearer token and
  HMAC-signed download URLs (401 on missing/tampered).
- mDNS LAN advertisement of cache capability with heartbeats.
- Peer fallback ingestion: local misses federate to LAN peers
  (streamed import, graceful 204 fallback).
- Abuse caps (32 MiB chunks, per-archive ceiling) and per-peer
  attribution counters across IPC/CLI/MCP.

## v0.5.2 — 2026-11-17

- Bounded CI output capture: 10 MiB ring per stream, tail wins on
  runaway output (daemon OOM-proof).
- Streaming cache downloads: archives stream from disk with HEAD /
  Range support instead of full-file RAM buffering.
- Cache index writes only on mutation and clean shutdown (no more
  per-lookup disk rewrites).
- README truth pass: version banner, 12 MCP tools, honest
  comparison-table calibration.

## v0.5.1 — 2026-11-17

- Fixed `get_cache_stats` MCP tool returning `{"enabled": false}` by routing queries through daemon IPC.
- Hardened doctor TCP port reachability test against ephemeral port reuse races.

## v0.5.0 — 2026-11-17

- Transparent LAN cache proxy: daemon-embedded `ACTIONS_CACHE_URL`
  server speaking the Actions Cache protocol (lookup with
  restore-key fallbacks, reserve/chunk/commit upload, HEAD +
  Range downloads), verified against the real client source.
- Content-addressed disk store (`~/.runner/cache/`, 10 GB LRU
  budget) with atomic commits and persisted hit/miss stats.
- Automatic `ACTIONS_CACHE_URL` + `ACTIONS_RUNTIME_TOKEN`
  injection into GitHub workers; graceful upstream fallback.
- `runner cache stats` / `runner cache clear`, IPC
  `cache_stats`/`cache_clear`, MCP `get_cache_stats`, dashboard
  KPI cards, and `/health.cache`.

## v0.4.5 — 2026-11-17

- Fail-closed spend ledger: corrupt/unreadable ledgers refuse new
  cloud provisioning (never $0.00 fail-open); the error surfaces
  in `cloud list` and `/health` instead of zero spend.
- Startup orphan reconciliation: live `runner-ci-*` droplets and
  workers are discovered, ledger-recorded, tracked, and reaped
  after the standard idle timeout.
- Standalone scale-to-zero watchdog task (30s cadence), decoupled
  from the GitHub loop; runs with any forge mix or none.
- Provision-failure recovery: failed bursts release the job
  record for retry; watchdog terminations clean up job records.

## v0.4.4 — 2026-11-17

- Atomic slot reservation across all three forge loops: concurrent
  polls can no longer over-dispatch a constrained host.
- Provider-namespaced job lifecycle: identical job IDs from
  different forges coexist; finishing never evicts another forge.
- Broadcast wakeups (`notify_waiters`) rouse every enabled forge.
- Sandboxed git checkout before GitLab/Bitbucket script execution
  (shallow clone with forge token auth; failures stream + fail).
- Per-forge poll health (`last_poll`, `queue_depth`, `last_error`)
  over IPC `status`, MCP `get_ci_status`/`diagnose_system`, and
  `runner status --format json`.
- Doc truth: `[gitlab]`/`[bitbucket]` config reference, `runner
  auth` for all forges, starter TOMLs, cache marked v0.5.0.

## v0.4.3 — 2026-11-17

- Multi-forge daemon wiring: the coordinator supervises GitLab CI
  and Bitbucket Pipelines (poll → claim → sandbox-execute → stream
  logs → report) alongside GitHub, with per-forge loops, capacity-
  first polling, and provider-namespaced in-flight dedup.
- `runner auth gitlab` / `runner auth bitbucket` credential
  management (0600 env file) with config environment overlay.

## v0.4.2 — 2026-11-17

- Fixed fatal daemon abort on startup whenever cloud bursting was
  enabled (`blocking_write` inside the tokio runtime; the
  coordinator spawn path is now fully async).
- In-flight job deduplication: each unique queued job dispatches
  or provisions exactly once across poll ticks.
- Cloud routing resolves the burst provider dynamically
  (DigitalOcean preferred, Render fallback) instead of hardcoding
  DigitalOcean.
- Documentation synchronized with the shipped product (release
  close-out, 11-tool MCP catalog, ledger-backed spend samples).

## v0.4.1 — 2026-11-17

- Persistent cloud spend ledger (`~/.runner/spend_ledger.json`) with
  hard budget stops in the coordinator.
- Dynamic eBPF IHL walking for IPv4 port checks (correct with IP
  options; malformed IHL < 5 drops).
- Mock cloud lifecycle harness proving
  `provision → watchdog poll → terminate` without credentials.
- `runner cloud list`, MCP `manage_cloud_capacity`, and `/health`
  report real spend (`spend_tracked: true`).

## v0.4.0 — 2026-11-16

- Phase 8: MCP expansion to 10 agent-native tools
  (`diagnose_system`, `test_provider`, `exec_command`) via
  dependency-injected `AgentTools` trait.
- Phase 9: embedded zero-dependency web dashboard (`/`, `/dashboard`)
  with host PSI gauges, KPI cards, fleet table, and cloud badge;
  `/health` enriched with PSI, governor level, cloud count.
- Phase 10: scale-to-zero cloud watchdog (5-minute idle reap),
  `runner cloud list|terminate|purge` CLI, MCP tool #11
  (`manage_cloud_capacity`), `CloudNode.launched_at` uptimes.
- 252 tests green; multi-arch (x86_64 + aarch64) release assets.

## v0.3.2 — 2026-11-16

- `runner doctor` host diagnostics (+ `--enterprise`, `--egress`,
  `--format json`) and `runner provider test <name>` credential
  validation.
- Root `--version`/`-V` flag.
- `runner hook install|uninstall`: zero-freeze pre-commit hooks with
  auto-detection (`cargo`/`npm`/`pytest`), `.bak` backups.
- Fix: `runner exec` direct mode inherits the caller's cwd.

## v0.3.1 — 2026-11-15

- `runner top` live terminal monitor (PSI gauges, governor, jobs).
- Webhook listener for sub-second dispatch (`RUNNER_WEBHOOK_SECRET`).
- MCP install helper + audit export; ETXTBSY spawn fix.

## v0.3.0 — 2026-11-15

- Dual-track open-core Cargo workspace (`runner-*` crates).
- Auth/audit/policy CLI, token store, tag release workflow.
- Zero-dependency install via release tarball fallback + one-liner.
- Enterprise hardening: native eBPF egress, Firecracker microVM
  tier, OIDC control plane (`runner server`).

## v0.1.0 — 2026-11-14

- Initial release: zero-freeze cgroups v2 governor (100/25/1 weight
  ladder, PSI poller, AFK boost), JIT-wrapped official worker,
  GitLab/Bitbucket/local provider matrix, 7 MCP tools, WireGuard
  mesh invite/join, DigitalOcean/Render bursting, systemd service.

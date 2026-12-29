# Roadmap

Flagship mission for `runner`: the undisputed #1 CI execution engine
across Linux, macOS, and native Windows — sub-second cold starts,
zero-freeze kernel resource governance, hardware accelerator
scheduling, defense-in-depth multi-tier sandboxing, verifiable
supply-chain provenance, and AI-agent-native fleet orchestration.
Identity guardrail: **zero-dependency single static binary** — accepted
work must not require new runtime services or heavyweight frameworks.

## Flagship North-Star Pillars

| # | Pillar | Bar |
|---|--------|-----|
| 1 | Hyperspeed Cold Starts | <= 25 ms Firecracker memory snapshot restore; < 5 ms CoW rootfs snapshots |
| 2 | Zero-Freeze Compute Governance | CPU, RAM, Disk governed without host starvation; Linux OCI CDI GPU isolation + read-only VRAM telemetry |
| 3 | Zero-Trust Cross-Platform Isolation | Firecracker KVM, rootless OCI, Seatbelt, Windows AppContainer/Restricted Token process trees, eBPF + nftables + WFP egress |
| 4 | Autonomous AI-Agent & Swarm Runtime | MCP stdio, dynamic resource reservations, intra-swarm preemption, spend ledgers |
| 5 | Enterprise Trust & Scale | Scoped SLSA provenance (Tier-1 MicroVM L3), OTLP/Prometheus telemetry, REAPI-free HTTP/WebDAV CAS route. v2.23.0 shipped the `HaBackend` trait, atomic file checkpoints, manual `/api/v1/ha/*` routes, and 1,024-node hydration. v2.24.0 shipped Candidate R: automated lease renewal, standby replication, serving-path fencing, live Prometheus histograms, CAS integrity, and MicroVM entropy reseeding |

Milestone progression (Candidates L through AI1 shipped through v2.31.0; v2.32.0 and v2.33.0 hardening follow):

```text
v2.17.0 (Candidate L) -> v2.18.0 (Candidate J) -> v2.19.0 (Candidate M)
  -> v2.20.0 (Candidate N) -> v2.21.0 (Candidate O) -> v2.22.0 (Candidate P)
  -> v2.23.0 (Candidate Q) -> v2.24.0 (Candidate R) -> v2.25.0 (Candidate S)
  -> v2.26.0 (Candidate T) -> v2.27.0 (Candidate U) -> v2.28.0 (Candidate V)
  -> v2.29.0 (Candidate W)
  -> v2.30.0 (Candidate X)
  -> v2.31.0 (Candidates Z–AI1)
  -> v2.32.0 (control plane auth, child-scoped egress, private tmp)
  -> v2.33.0 (credential, egress, HA, health, and listen hardening)
```

## Shipped (v2.16.1 and prior)

- Audit-log patch release: `ENV_MUTEX` serialization of audit test
  environment mutation (v2.16.1, `c964a52`).
- Win11 verification merge (PR `#3`, `22e17d5`): `docs/windows.md`
  disclosure of `Runner.Worker.exe` parent-only WFP app-ID scoping,
  fail-closed `unknown` dashboard RBAC fallback, 6/6 CI green across
  Linux, macOS, and native Windows, 8 live release assets.
- World-class hybrid web console & RBAC: `runner dashboard` / `runner ui`
  CLI (loopback serve, fail-open browser launch, pre-shared console
  token), authenticated SSE metrics streaming (`/api/v1/stream`),
  Viewer/Operator/Admin roles resolved from OIDC groups with HTTP
  401/403 enforcement (v2.16.0, Candidate K delivered).
- Air-gapped single-bundle console UI: zero-dependency embedded page
  with live PSI gauges, governor meters, jobs/OCI/swarm telemetry,
  fetch-streaming SSE consumer (reconnect, watchdog, session
  expiry), and role-gated action buttons with confirmations.
- RBAC-gated mutation endpoints: `POST /api/v1/jobs/:id/cancel`
  (administrative supervisor cancel + `job_cancel` IPC),
  `/api/v1/cache/prune` (dry-run capable, off-runtime), and
  `/api/v1/swarms/:id/kill`, plus `GET /api/v1/whoami` identity.
- Actor-attributed audit logging: every authorized mutation lands
  in the tamper-evident SHA-256 ledger (fail-open and loud), with
  `RUNNER_SOCK` / `RUNNER_AUDIT_LOG` overrides keeping tests hermetic.
- Hardware Copy-on-Write (CoW) Snapshots: zero-dependency cross-platform
  block cloning engine (`crates/runner-core/src/fs/cow.rs`), APFS `clonefile`,
  Linux `ioctl(FICLONE)` and `copy_file_range`, Windows ReFS
  `FSCTL_DUPLICATE_EXTENTS_TO_FILE`, empirical capability probe, and
  recursive tree cloner (v2.15.0 & v2.15.1, Candidate I delivered).
- OCI Image rootfs snapshot cache (`crates/runner-sandbox/src/oci/snapshot.rs`):
  atomic `.complete` sentinel, instant <5ms container rootfs provisioning,
  fail-open staging resilience, and snapshots-first storage GC eviction.
- AI Agent workspace snapshots and rollback (`runner snapshot` CLI + MCP
  `runner_snapshot` tool) with 4-phase scan-then-act recursive reconciler.
- `runner doctor` CoW storage capability probe and diagnostics reporting
  Native block cloning vs Fallback plain copy.
- Windows native snapshot test assertion fix for non-Unix exotic file clones
  achieving 100% green 6/6 CI on `main` (v2.15.1).

- Disk pressure-gated cache eviction & safety signpost: two-tier
  storage governor (90% high trigger, 80% low target), `runner image rm`,
  Plentiful Disk Invariant (<90% untouched), `runner doctor` storage check
  (v2.13.0, Candidate G delivered).
- Forge federation & universal device-code auth (`runner auth`):
  RFC 8628 OAuth device flow for GitHub, gitlab.com, and self-hosted GitLab,
  0600 POSIX / owner-only Win32 DACL store with cross-process flock,
  native git credential helper (`runner auth git-credential`) with
  line-injection defense, daemonless OCI cross-auth with realm SSRF
  defense and manifest byte hashing (v2.14.0, Candidate H delivered).
- Zero-freeze governor, JIT worker wrap, 4-provider matrix.
- 12 MCP tools, embedded dashboard, OIDC control plane.
- Mesh federation, cloud bursting + 5-minute scale-to-zero watchdog.
- eBPF egress, microVM tier, audit/policy, hooks, doctor.
- Spend ledger + budget stops, dynamic eBPF IHL walking, mock
  cloud lifecycle harness.
- Real `runner init` onboarding (config merge, token store, layout seed).
- Tier-1 vsock guest dispatch (`runner-guest-agent`, loopback-gated).
- Zero-flake spawn retry, zero doc warnings, opt-in live-KVM harness.
- WAN peer WireGuard execution transport (loopback-gated, direct peers).
- macOS Apple Silicon port (Darwin QoS pinning, launchd, CI matrix).
- NAT traversal for WAN peers (STUN reflexive discovery, observed-source
  routing through cone + symmetric NAT, JoinAccept).
- Per-repo cache isolation (`owner/repo` namespacing, legacy `global`
  fallback) + doctor NAT diagnostics.
- Supply-chain gates, pruned tokio, IPv6 eBPF walk, docs truth (v1.7.1).
- WSL2 supported path: preflights, smoke CI, doctor expectation (v1.7.2).
- Native Windows Tier-3 MVP: cross-compiled exe, shims, install.ps1 (v1.8.0).
- Native windows-latest CI: 6th green job, full suite on real Windows (v1.8.1).
- macOS Seatbelt Tier-2: sandbox_init FFI, job profiles, pre_exec hook (v1.9.0).
- Seatbelt TMPDIR carve-out + doctor Tier-2 verdict fix (v1.9.1).
- Native Windows Job Objects governor: Win32 sensing, weight ladder (v2.0.0).
- Firecracker HTTP framing fix: header/Content-Length reads (v2.0.1).
- Tier-1 in-guest dispatch: vsock suffix, musl agent, live success (v2.1.0).
- Windows hardening: Win32 topology, named-pipe IPC, stop/top (v2.2.0).
- Strict sandbox mode: fail-closed exec/start/doctor guardrails (v2.3.0).
- Strict everywhere + audit trail: daemon strict, DACLs, spend gate (v2.4.0).
- Mobile worker & hardware resilience: vsock drain, power engine, audit (v2.5.0).
- Windows WFP egress filtering & universal network boundary: dynamic
  session, parity suite, eBPF fixes, job-scoped guard (v2.6.0).
- MCP dynamic resource reservations: v2 envelopes, preemption,
  spend ledger, expiry watchdog (v2.7.0).
- Network boundary hardening follow-through: Seatbelt network
  verbs, per-job WFP app scoping, nftables attach, configurable
  reservation limits & pricing (v2.8.0).
- LAN mesh cache federation & peer streaming: background peer
  table, scatter-gather queries, verified chunk streaming, donor
  governance + `cache peers` CLI (v2.9.0, Candidate B delivered).
- Container runtime isolation tier: OCI probing, rootless
  lifecycle, egress/offline boundaries, CLI/doctor/MCP wire-up
  (v2.10.0, Candidate D delivered).
- Windows clippy patch: cfg-gated timeout const, platform-split
  exec-bit helper (v2.10.1).
- Standalone OCI image pull & layer assembly: registry client,
  verified layer cache, safe unpacker, auto-pull, `runner image`
  CLI, platform-aware doctor guidance (v2.11.0, Candidate E
  delivered).
- Windows symlink patch: portable container-absolute link
  resolution across Windows-MSVC and Windows-GNU (v2.11.1).
- Autonomous multi-agent swarms: session protocol, 0ms handover,
  priority preemption, spend ledger, multi-tier dispatch, event
  bus, `runner swarm` CLI, doctor integration (v2.12.0,
  Candidate F delivered).
- Supply-chain patch: `publish = false` workspace protection
  satisfying `cargo deny` under the commercial license (v2.12.1).

## Shipped (v2.29.0 and prior)

Candidates L (`v2.17.0`) through Q (`v2.23.0`) shipped in the
v2.23.0 tag. Candidate R (`v2.24.0`) shipped in Waves 1–3 below.
Candidate S (`v2.25.0`, Phases 1–4) shipped in the v2.25.0 tag.
Candidate T (`v2.26.0`, Phases 1–4) shipped in the v2.26.0 tag.
Candidate U (v2.27.0, Phases 1–5) shipped in the v2.27.0 tag.
Candidate V (v2.28.0, Phases 1–4) shipped in the v2.28.0 tag.
Candidate W (v2.29.0, Phases 1–4) shipped in the v2.29.0 tag.
Historical notes through v2.16.1 stay in the section above.

### Candidate L — Fortress Runner (v2.17.0 work)

- **Phase 1** (`6e371ef`): sensitive-mount and whiteout boundaries
  with an adversarial suite.
- **Phase 2** (`7a5a160`, follow-up `b1c6407`): mapped-v6 egress
  parity and linear symlink-traced mount admission.
- **Phase 3** (`43fe4a0`): resource exhaustion and credential
  hygiene (`pids.max`, streaming aborts, ZIP preflight, token
  file mode).
- **Phase 4** (`0a5d142`, `7ad83ed`): throttle and Content-Range
  overflow fixes, shared invariant drivers, and an isolated `fuzz/`
  workspace. Stable coverage is `tests/test_fuzz_corpus.rs`
  (curated seeds plus 2_000 SplitMix64 mutations). Nightly
  libFuzzer runs are documented in `SECURITY.md`.
- **Phase 5**: `SECURITY.md` plus this roadmap and changelog sync.

### Candidate J — Accelerator routing and HTTP relay (v2.18.0 work)

- **Phase 1** (`525211c`): capability routing, VRAM telemetry, and
  donor caps.
- **Phase 2** (`6da945b`): Linux OCI CDI GPU isolation and bounded
  `/dev/kvm`.
- **Phase 3** (`231b614`, `9fd59ef`, `2af879d`): container `--gpu`
  / `--kvm` / strict devices, CDI edit dedup, and the HTTP relay
  fallback for a blocked UDP handshake.

### Candidate M — Hyperspeed Cold Starts (v2.19.0 work)

- **Phase 1** (`ed75273`, polish `06249bf`): Firecracker full
  snapshot restore from per-VM CoW golden drives. `[sandbox.microvm]`
  defaults snapshots on.
- **Phase 2** (`6052507`, polish `214076c`): predictive bare git
  mirrors. `[sandbox.mirrors]` warms a self-contained checkout
  before JIT mint, with tokens only in the child environment.
- **Phase 3** (`4347b99`, polish `2c61dda`): pre-warmed CoW
  workspace pool. `[sandbox.workspaces]` claims a ready checkout
  or clones the mirror baseline, and falls open to a cold
  workspace. No new workspace crates.

### Candidate N — Universal Cross-Platform Sandbox Parity & Multi-Cloud Elasticity (v2.20.0 work)

- **Phase 1** (`98b7469`, fix `00f21f2`): native Windows Tier-2
  AppContainer and RestrictedToken confinement.
  `FWPM_CONDITION_ALE_PACKAGE_ID` covers descendant `pwsh.exe`,
  `node.exe`, and `cargo.exe`. `--strict` requires the
  AppContainer profile.
- **Phase 1** (`f260413`): `RUNNER_TOOL_CACHE` is resolved from
  config, the environment, or the platform cache and injected
  into local, peer, and sandbox launches. `runner doctor`
  reports it.
- **Phase 2** (`735d504`): REST burst drivers for Hetzner, AWS
  EC2 Spot (SigV4), GCP, and Azure Spot (optional Flexible VMSS),
  plus an HMAC-SHA256 signed generic webhook. DigitalOcean and
  Render stay. No bare-metal PXE. macOS
  `Virtualization.framework` guests stay in the Parked nested-virt
  section below.

### Candidate O — Verifiable Scoped Provenance, REAPI-Free CAS & OpenTelemetry Observability (v2.21.0 work)

- **Phase 1** (`10f9fcc`): zero-dependency OTLP traces and a
  Prometheus `/metrics` endpoint in `runner-telemetry`.
- **Phase 2** (`9f1d7a0`): `runner audit attest` and
  `verify-statement` HMAC-SHA256 in-toto/SLSA provenance, plus
  scoped `/cas/:sha256` routes on the LAN cache proxy.
- **Phase 3** (`a83dd0e`): bounded flake intelligence (128 jobs,
  32 samples) and the `get_flake_bisect` MCP bisect bundle.
- macOS `Virtualization.framework` guests stay in the Parked
  nested-virt section below.

### Candidate P — Active/Standby HA Coordinator Failover & Public Benchmark Certification (v2.22.0 work)

- **Phase 1** (`8406fac`): fenced Active/Standby lease, the
  `HaBackend` trait, atomic file checkpoints, manual
  `/api/v1/ha/*` routes, and 1,024-node hydration. `[ha]` is off
  unless enabled. Automated background lease renewal, standby
  checkpoint replication, and serving-path fencing complete under
  Candidate R Wave 2.
- **Phase 2** (`7bb4f9e`): multi-tenant job and USD quotas, plus
  chargeback JSON/CSV and `GET /api/v1/chargeback`.
- **Phase 3** (`eabb6aa`): `runner bench` for cow clone, CAS
  throughput, flake tracking, and HA hydrate latency.
- macOS `Virtualization.framework` guests stay in the Parked
  nested-virt section below.

### Candidate Q — Offline Commercial Entitlement and Open-Core Enterprise Boundary (v2.23.0 work)

- **Phase 1** (`675f12c`): offline EdDSA verification and
  `runner license activate`, `status`, and `clear`.
  `RUNNER_LICENSE` overrides the license file. The private minting
  key stays off-repo.
- **Phase 2** (`0d0d4e6`): `doctor --enterprise` license check, and
  tests that core crates do not depend on `runner-enterprise` and
  that production sources embed no private key.
- Core crates (`runner-core`, `runner-sandbox`, `runner-telemetry`,
  `runner-providers`, `runner-guest-agent`) stay independent of
  `runner-enterprise`.
- macOS `Virtualization.framework` guests stay in the Parked
  nested-virt section below.

### Candidate R — Production, Security, Infrastructure & Performance Hardening (v2.24.0)

### Wave 1 (P0 Bugs, Panics & Fail-Closed Guards)

- Linux `--user --uninstall` in `install.sh`, a `$TMP_DL` cleanup
  trap, and a `test_release_smoke.rs` check.
- `redact.rs` UTF-8 char-boundary truncation.
- GitLab and Bitbucket trace and log secret redaction.
- Fail-closed existing `fleet-policy.toml` (`policy.rs`) and
  `config.toml` (`config.rs`).
- Foreign TOML table preservation in `runner init` (`init.rs`).
- `can_sandbox()` Windows AppContainer probe for
  `runner start --strict` (`main.rs`).
- Stale OCI doc fix (`driver.rs`) and `--daemon` help that says
  the process stays in the foreground under systemd, launchd, or
  setsid.
- Shared `StoreLock` and `atomic_private_write` for
  `ReservationSpendLedger`, `ChargebackLedger`, and `SpendLedger`.

### Wave 2 (Security Boundaries, Supply Chain, Licensing & HA Closure)

- Worker archive SHA-256 verification and a version check
  (`worker.rs`).
- SHA-pinned GitHub Actions `uses:`, a toolchain pin, SLSA Build
  L2 `attest-build-provenance` in `release.yml`, `install.ps1
  -Version`, expanded release smoke, and
  `.github/dependabot.yml`.
- Automated HA Active/Standby background lease renewal, a
  replication loop, `HaRole::Active` / `validate_fence` serving
  gates, `doctor --strict` non-local and non-memory checks, and
  multi-process failover tests.
- `LicenseClaims.max_nodes` enforcement and a
  `RUNNER_LICENSE_PUBKEY` override warning.
- Persistent invite nonces and relay auth rate-limiting.
- `[sandbox] untrusted_strict = true` by default for webhooks,
  fork PRs, and WAN jobs, plus per-job (`tier`, `strict`,
  `is_live`) attestation and pwn-request detection.

### Wave 3 (Observability, Cache/CAS Integrity, MicroVM Entropy, Cgroup Hard Caps & Ops Docs)

- The remaining six `/metrics` series and core latency histograms.
- A shared `OnceLock<reqwest::Client>` OTLP client and job
  dispatch trace export.
- CAS read and startup digest checks, rejection of unhashed peer
  cache imports, an `IndexFile.version` check, and opt-in
  branch/PR read-only cache scoping.
- Firecracker guest CRNG reseeding (`RNDRESEEDCRNG`) on snapshot
  resume.
- `[governor] memory_max_mb` and `cpu_max_percent` cgroups v2 caps
  and per-slice PSI priority.
- `docs/operations.md` runbooks, a stderr alert on audit write
  failure, and published `runner bench` baselines
  (`docs/BENCHMARKS.md`).

## Flagship Horizon — shipped through v2.30.0

Candidates L (`v2.17.0`) through Q (`v2.23.0`) shipped in the
v2.23.0 tag. Candidate R (`v2.24.0`, Waves 1–3), Candidate S
(`v2.25.0`, Phases 1–4), Candidate T (`v2.26.0`, Phases 1–4),
Candidate U (v2.27.0, Phases 1–5), Candidate V (v2.28.0,
Phases 1–4), and Candidate W (v2.29.0, Phases 1–4) shipped
on top of that tag. Candidate X (Phases 1–5), Candidate L + Y,
and the 19 security and infrastructure hardening stages
(`33b11cb..558d562`) shipped in v2.30.0. macOS
`Virtualization.framework` guests stay parked under CI nested-virt.

## Shipped in v2.30.0: Candidate X — Lazy MicroVM Snapshots, Zero-Trust Egress & Fleet Telemetry (Phases 1–5)

Shipped (Parts 1–3, `X1`–`X5`) in v2.30.0, together with
Candidate L + Y and the 19 security and infrastructure hardening
stages (`S` through `Y2`, `33b11cb..558d562`).

- **Part 1 — Phases 1–2 (`X1` memory telemetry, `X4` HA
  coordination)**: host memory telemetry (SMBIOS/DDR
  generations, swap/zram, NUMA, ECC, PSI, commit charge,
  deterministic placement tiers), cgroup memory/CPU caps,
  fencing HA coordinator (memory/file/HTTP backends,
  etag-conditional object store, split-brain simulator, fence
  tokens, monotonic renewal deadlines), fleet registry, audit
  continuity, and OCI env limit plumbing.
- **Part 2 — Phases 3–4 (`X3` OCI distribution and CoW
  storage, `X2` sleep-proof PTY broker)**: hardlink-preserving
  CoW clones, pinned registry client with blocked-IP refusal
  and validated redirects, resumable downloads, verified
  unpack, single-flight pulls, `PinLease` GC protection;
  headless VT, `mux/v1` broker (slots, cursors, writer leases,
  takeover, replay), in-agent mux dispatch, host ConPTY
  sessions, reconnecting mux client, and additive
  `--mux/--pane/--read-only/--takeover` attach flags.
- **Part 3 — Phase 5 (`X5` lazy snapshots and zero-trust
  egress, plus `X1`–`X5` integration)**: hypervisor capability
  probes, in-process `userfaultfd` lazy-memory engine
  (`memfd` + `MAP_SHARED`, COPY/ZEROPAGE fault serving,
  fd-passing handshake server, prefer/require policies),
  OOM/WIPEONFORK hardening, per-restore VM-generation ids with
  guest `post_resume` reseeds, fail-closed `NetworkProfile`
  resolution (Offline/Filtered/DomainAllowlist/PrivateVnet
  across nftables, eBPF, Seatbelt, and WFP), loopback-only
  `runner machine port` tunnels, `runner memory-probe`,
  `runner doctor --storage-json`, `/api/v1/hardware` memory/
  storage/`vm_caps` legs, `ha_status` fence/deadline/backend
  telemetry with a live dashboard HA panel.
- **Candidate L + Y (`33b11cb`, `aa36dad`)**: commercial 5-PC cap,
  live `has_feature()` gates, Win/WSL2 unified `host_id` dedup,
  locked escrow, operator TUI sanitization, `StatusProbeCache`,
  locked/bounded/rotatable `O_NOFOLLOW` audit log, chunk-boundary
  `StreamingRedactor`, vectorized `RingBuffer`, signature-first
  RFC 8725 `LicenseVerifier`, and measurement-clean `runner bench`
  with `IQR`/`MAD`/Mann–Whitney U regression checks.
- **19 hardening stages (`33b11cb..558d562`)**: hermetic bootstrap
  and IMDSv2 (`B1`), streamed snapshot integrity (`S`), preemption
  billing closure and DRF placement (`F`), forge replay/ETag/
  same-origin pagination/path validation (`G`), streaming CAS and
  federation pinning (`C`), OIDC nonce/PKCE, constant-time bearer,
  and `0o600` atomic tenants (`A`), bounded MCP stdio and container
  env/mount guards (`H`), hardened mirror env and pool locking
  (`M`), bounded IPC/vsock/guest framing, symlink-safe binds, and
  registry timeouts (`N`, `O`), HA no-redirect/bounded-body/`0o600`
  state guards (`P`), `O_NOFOLLOW` device-flow/credential/worker
  hardening (`Q`), OCI/JIT link and redirect guards (`R`), atomic
  MCP install/PID/policy loading (`T`), guarded
  config/`git_credential`/hook atomic IO (`U`), no-redirect
  secret-scrubbed cloud HTTP (`V`, `W`), `O_NOFOLLOW` atomic
  machine/bench persistence and systemd unit guards (`X`), and
  symlink-safe image prune/`init`/browser URL guards (`Y2`).

## Shipped in v2.33.0

Shipped after v2.32.0: credential files refuse group or world
read bits, the secret proxy fails closed on malformed responses,
IPv6 and nftables egress drop loopback, link-local, and related
ranges, Landlock no longer handles TCP, captured exec starts from
a cleared environment, HA lease writes require Admin and a
holder-checked clear, the HA replication token is scoped to
replicate and lease routes, expired fleet nodes cannot heartbeat
themselves back to life, unauthenticated `/health` is status and
version only, and plain-HTTP server and dashboard binds stay on
loopback unless `--allow-insecure-remote` is set.

## Shipped in v2.32.0

Shipped after v2.31.0: bearer-authenticated fleet registration
with atomic live-runner refresh, live egress enforcement and
child-scoped Windows WFP rules, Landlock workspace plus private
`tmp` (`0700`), bounded secret-proxy ClientHello inspection, and
pinned installer and CI supply-chain checks. The vsock,
machine-runtime, and proxy-bridge test races from that range are
closed.

## Shipped in v2.31.0: Candidates Z–AI1

Shipped after v2.30.0: Candidates Z–AE, declarative egress and
the loopback placeholder proxy (`AF1`–`AF4`), secret-proxy
hardening and the `<uds>_5001` vsock seam (`AG1`–`AG3`), the
in-guest `proxy_bridge` and MicroVm driver wiring (`AH1`–`AH2`),
and the sixth fuzz driver (`AI1`). Container-tier secret
bindings and Windows MicroVm proxying still fail closed.
End-to-end MicroVm proxying is verified via hermetic UDS seam
tests without live KVM execution in CI.

## Planned Horizon (Post-v2.30.0): Candidates Z–AJ

Candidates Z–AI1 shipped in v2.31.0. The v2.32.0 and v2.33.0
hardening releases shipped after that. Candidate AJ remains
planned. The bullets below preserve the original post-v2.30.0
horizon text.

- **Candidate Z — Unprivileged Linux LSM, Seccomp-BPF, Storage CoW
  L2 & `DaemonLock`**: pure-Rust Landlock LSM (ABI v1–v6 without
  userns), seccomp-bpf allowlist/blocklist (`io_uring`, `kexec`,
  `keyctl`, `open_by_handle_at`, `ptrace`, `personality`, x32
  alias), `pivot_root` + fresh `/proc` + `close_range()`, idmapped
  OverlayFS + EROFS / `SEEK_HOLE` sparse reclaim on top of the
  shipped range cloner, `d_type`/Dev-Drive/WSL9p `doctor` checks,
  and OS-locked `DaemonLock` mutual exclusion.
- **Candidate AA — FastCDC Deduplicated CAS, S3-FIFO Eviction &
  Fork-Trust Cache Isolation**: pure-Rust FastCDC (`cache/cdc.rs`,
  16K/64K/256K Gear hashing) + content-addressed chunk store,
  S3-FIFO scan-resistant eviction, append-ahead `wal.rs` + dir-fd
  `fsync`, and branch/fork-isolated read-only cache trust scopes
  (`Scope { owner_repo, ref_class, fork_isolated }`).
- **Candidate AB — Computer-Use Virtual Display, Air-Gapped Web PTY
  & CSP Hardening**: embedded pure-JS ANSI WebSocket PTY terminal
  in `dashboard.html`, headless Wayland/Xdummy/Xvnc dirty-tile
  Zstd/PNG streaming + in-process RFB gateway, AT-SPI2/UIA/
  AXUIElement computer-use arbitration lock, pure-DOM 1,024+ node
  scaling, and Axum `security_headers_layer`
  (`Content-Security-Policy` SHA-256 hashes, `frame-ancestors
  'none'`).
- **Candidate AC — Encrypted Multi-Path WAN Roaming, STUN SSRF Gate
  & Sub-50ms Power Handover**: `StunCandidateFilter` SSRF guard +
  concurrent `race_candidates` dialer + DPLPMTUD MTU discovery +
  zero-drop tunnel roaming; orphan-proof `PR_SET_PDEATHSIG` /
  direct DBus `Inhibit()`, sub-50ms wake/sleep handover, and
  Windows S3/S0ix refinements.
- **Candidate AD — Asymmetric SLSA/DSSE Provenance, Protocol-Level
  MCP Concurrency & Crate-Isolated Licensing**: asymmetric
  `EnvelopeVerifier` (`Ed25519`/`ECDSA P-256`/`short-lived X.509`)
  + Merkle inclusion/consistency proofs in `provenance.rs`,
  optional `runner-license` crate extraction (L2 network-closure
  zero), volatile-zeroized `SecretString` in `auth/store.rs`,
  phased `McpSessionPhase` + `CancellationTable` + `Semaphore`
  concurrency, and multi-org forge priority lanes (`Completion >
  Claim > Trace > Poll`) + `Retry-After` pacing.
- **Candidate AE — Unified Histograms, Persistent Statistical Flake
  Bisection, Hardware QoS & `ETXTBSY` Fix**: canonical histogram
  plus `ExponentialHistogram` on the shipped `LatencyHistogram`
  base, disk-persisted `FlakeTracker` under `StoreLock` with PSI
  filtering + Wilson/SPRT confidence testing, bounded async OTLP
  collector queue, CI `runner bench` regression comparator gating,
  Linux `resctrl` CAT/MBA + ARM MPAM + `CommitLimit`/
  `NOTE_MEMORYSTATUS_*` pressure parity beyond today's sensing,
  `CloudHypervisor`/`WindowsHcs` probes, and fixing the
  pre-existing `tests/test_egress_guard.rs:72` parallel `ETXTBSY`
  flake.
- **Candidate AF — Zero-Secret Placeholder Proxy, Machine Identity
  & Egress Controls**: host-side outbound HTTPS secret proxy
  substituting sandbox-visible placeholders with workspace/direct
  secrets on egress (preventing in-sandbox key exfiltration), signed
  per-machine workload identity assertions (`machine_id`/`tenant_id`
  JWTs without embedded credentials), declarative per-sandbox egress
  policies (block-all, domain/CIDR allowlists), and operator-supplied
  upstream HTTP/SOCKS5 proxy chaining.
- **Candidate AG — Live Hot-Resize, Wake-on-Request, Shared
  Workspace Volume & Storage Lifecycle**: zero-restart live
  vCPU/RAM/disk resize across running containers and microVMs
  (preserving open PTY sessions), configurable idle auto-pause with
  transparent wake-on-exec/SSH/ingress plus max-run cooldown
  enforcement, non-FUSE workspace shared volumes mounted across
  tenant sandboxes, retention archival/deletion policies with pause
  sync checks, OCI-image-to-snapshot import, machine `key=value`
  labels, and streaming console logs + bulk file transfer helpers.
- **Candidate AH — Port Publishing, Lifecycle Webhooks, Fork Branch
  Hooks & Multi-OS Targets**: one-command HTTPS preview tunnels for
  sandbox ports (public or token-gated links plus custom-domain
  reverse-proxy support), configurable outbound signed webhooks on
  machine/snapshot state transitions, pluggable pre/post-fork
  database/state branching hooks, GPU capacity wait queues (`--queue`)
  + private OpenAI-compatible inference templates, pre-warmed macOS
  CI/simulator pools, Android/ADB sandbox backend, and a lightweight
  desktop ADE SSH/URI bridge.
- **Candidate AI — Full Control-Plane Dashboard Parity, Workspaces
  & CI Explanation Checks**: interactive create/fork/snapshot wizards,
  filterable OS/GPU snapshot catalog (official + workspace), `⌘K`
  command search and bulk row selection, workspace switcher/members/
  OAuth apps, Secrets/API-Keys/Webhooks/Endpoints/Usage panels with
  hourly and daily start-rate quotas, onboarding repo-connect wizard,
  and CI commit check-run diagnostics explaining rejected or
  interrupted jobs.
- **Candidate AJ — Agent-First Docs (`/llms.txt`), Agent Operator
  Manual & Compliance Readiness**: machine-readable `/llms.txt`,
  `/llms-full.txt`, and `.md` doc variants, expanded single-command
  `runner mcp init` installers, dedicated `docs/agent-manual.md`
  (covering `runner` workflows, headless browser options, and optional
  non-headless Kimi WebBridge extension + CLI setup alongside tested
  alternatives), acceptable-use anti-abuse telemetry guardrails, and
  self-hostable SOC 2/DPA/sub-processor control-attestation evidence
  exports.

## Shipped in v2.25.0: Candidate S — Resource-Aware Best-Fit Routing, GPU Elasticity & AI/Human Selection Controls

Shipped (Phases 1–4) in the v2.25.0 tag.

### Phase 1 — GPU model/SKU matching and default best-fit (implemented)

- Query the NVML device product name (`nvmlDeviceGetName`: H100, RTX
  PRO 6000, A100, RTX 5090, RTX 4090, L4, T4, and the rest) and
  architecture or compute metadata in `vram.rs`.
- Apply lowest-qualifying ("best-fit") scheduling by default across
  every resource dimension: GPU/VRAM, vCPU, RAM, and cloud SKUs.
- Use that policy both when `vram.rs` picks a device on one host and
  when `route_job` picks a fleet peer, so an H100, a high-core node,
  or a large VM stays free when a smaller qualifying card or node
  meets the job's floor.

### Phase 2 — Explicit overrides and default transparency (implemented)

- Expose opt-out selection policies: `max-headroom`, `local-first`,
  explicit GPU SKU labels (`gpu-h100`, `gpu-4090`, `gpu-t4`), node
  pins, and CLI, config, and MCP overrides.
- State the `best-fit` default and the manual choices in CLI
  `--help`, `config.toml` / `runner.toml`, native MCP tool
  descriptions and JSON output, `AGENTS.md`, and `README.md`, so a
  person and an autonomous agent can both see the default and how to
  override it on purpose.

### Phase 3 — Multi-GPU single-job pinning and CDI hook policy (implemented)

- Support `gpu-count-N` multi-card holds and
  `CUDA_VISIBLE_DEVICES=0,1,...` for one distributed job in
  `HostCapabilities::pick_devices` (via `pick_n_devices_with_policy`:
  atomic per-vendor take-N, fail closed below N; `--gpu-count` /
  MCP `gpu_count` for one-shot commands).
- Add scoped, audited CDI mount and runtime rules that stay
  compatible with standard `nvidia-ctk` specs and keep fail-closed
  security (allowlisted `createContainer` hooks: verified
  `nvidia-cdi-hook` binary, four audited subcommands, safe
  args/env; standard driver/library mounts pass, sensitive host
  paths stay blocked).

### Phase 4 — Opt-in cloud GPU bursting (implemented)

- Add GPU instance and machine SKUs, plus cost-guardrail billing
  rates, on AWS, GCP, Azure, and webhook burst configs
  (`[[cloud.<provider>.gpu_profiles]]`, `[cloud] allow_gpu_burst`
  defaulting off, `max_gpu_hourly_rate_usd`).
- Match the lowest-qualifying SKU. `route_job` may burst a GPU job
  to cloud only after local and peer capacity is exhausted
  (`RouteDecision::CloudGpu`; cheapest sufficient shape under
  best-fit/local-first, KVM jobs still wait).

## Shipped in v2.27.0: Candidate U — Persistent Machines, Tenant Control Plane & Universal GPU

Shipped (Phases 1–5) in the v2.27.0 tag.

- **Part 1** (`c3c7b1f`, `b964c64`): persistent named
  sandboxes, live microVM forking, workload profiles; closure
  fixes (fork preflight, capture cleanup, store lock,
  subuid==subgid).
- **Phase 3**: machine CLI + dispatch (`machine create/fork/
  exec/attach/...`), guest-agent persistent mode, doctor + IPC
  + MCP machine tools (`machine_*`), schema/docs lockstep.
- **Phase 4**: multi-tenant control plane (`TenantStore` with
  strict slugs, hashed API keys, single-use enrollment tokens,
  atomic store-locked tenant quota + fork profile checks),
  tenant machine routes, role-gated dashboard sections.
- **Phase 5**: generic PCI GPU discovery (Intel + future
  vendors via DRM class/vendor ids, `gpu-generic-<vendor>`
  pins, `ONEAPI_DEVICE_SELECTOR` + `ZE_AFFINITY_MASK`
  placement, `lmem_total` sysfs fallback, vendor-agnostic CDI
  (`<vendor>/(gpu|mig|accel)` + `gpu.intel.com/{i915,xe}`)),
  expanded GPU SKU coverage (`gb200`, `mi325x`, `max-1550`).

## Shipped in v2.29.0: Candidate W — Hardware Placement, Live Attach & Enterprise Hardware Telemetry

Shipped (Phases 1–4, `d5130dd..03eb6da3`) in the v2.29.0 tag.

- **Phase 1**: extended CPU topology (`CoreClass` P/E/LP-E
  classes, L3/NUMA locality, float-ratio `compute_units`), GPU
  hardware slice inventory (primary-card DRM filter, MIG/AMD/Xe
  kinds, `best-fit` planner, strict gating), `dmem`/cache-QoS
  sensing, and off-Unix CDI device refusal.
- **Phase 2**: lockstep bidirectional `PtyStream` over the
  guest UDS channel — byte-wise stdin pump, end-marker session
  reuse, opt-in `stream_stdin`, PID-1-gated orphan reaping —
  with pre-spawn MicroVM pin validation.
- **Phase 3**: `[sandbox.machines]` CPU-template/vCPU-pin/
  strict-slice knobs, deterministic `select_pinned_cpus`, pure
  `validate_or_plan_gpu_slice`, OCI cpuset/`period` bundle keys,
  post-start cgroup placement (cpuset, low-latency `cpu.max`,
  `PR_SCHED_CORE`, `dmem`), and live streaming MicroVM attach
  over `PtyStream` with cancellable `FdPollReader` stdin and
  `SIGWINCH` forwarding.
- **Phase 4**: `runner doctor` hardware-slicing report, fleet
  `compute_units`/`gpu_slice_count` telemetry (preserved across
  HA checkpoints), authenticated `GET /api/v1/hardware` plus
  the `/api/v1/stream` `"hardware"` leg, and the live Host
  Hardware & ComputeUnits dashboard panel.

## Shipped in v2.28.0: Candidate V — Multi-Backend Persistent Machines

Shipped (Phases 1–4) in the v2.28.0 tag.

- **Phase 1**: guest PTY + timeout process-group kill,
  service supervisor introspection, persistent vsock streams
  (`exec_in_microvm_session`), `exec_in_machine` across
  backends, PID-liveness reconcile, Windows
  `GetExitCodeProcess` liveness check.
- **Phase 2**: persistent container lifecycle (`Start` through
  the persistent OCI starter with a metadata-only fallback) and
  container exec with record env, limits, GPUs, and the service
  gate.
- **Phase 3**: multi-backend `machine exec`/`attach`/`control`
  CLI (endpoint or interactive-shell attach on Unix TTYs) with
  MCP `machine_exec`/`machine_control` runtime parity; all 20
  tool input schemas frozen.
- **Phase 4**: enterprise `POST /api/v1/machines/:name/exec`
  (409/400/502 mapping, timeouts as data), runtime-backed
  control route, liveness sweeps on list/quota/SSE legs, and an
  operator-gated dashboard exec action.

## Shipped in v2.26.0: Candidate T — Multi-Forge GPU Parity & Cloud Auto-Join

Shipped (Phases 1–4) in the v2.26.0 tag.

- **Phase 1**: GitLab `tags` / Bitbucket `labels` route through
  the shared forge placement helper (`parse_job_requirements`,
  best-fit/WAN/cloud routing, atomic GPU holds with device
  pins); unplaceable claims fail closed instead of running
  unconfined.
- **Phase 2**: opt-in `[cloud.bootstrap]` renders a validated
  POSIX cloud-init join script into AWS `UserData`, GCP
  `startup-script`, Azure `customData`, and DigitalOcean /
  Hetzner / webhook `user_data` (join secret via
  `RUNNER_CLOUD_JOIN_TOKEN`, redacted from every error path).
- **Phase 3**: NFS-free cross-host HA via `HttpHaBackend`
  over `GET`/`POST /api/v1/ha/lease` (mutex-guarded CAS store,
  typed `409` fencing, air-gap refusal); daemon `status` reports
  live `active_jobs`, `mesh_nodes`, and `active_slots`.
- **Phase 4**: interactive console upgrades — daemon IPC
  `undrain` / `set_selection_policy` plus `selection_policy` and
  `gpu_devices` on `snapshot`; RBAC + HA-gated
  drain/undrain/policy/terminate/purge proxy routes with audit;
  single-file dashboard panels for GPUs, peers, and cloud spend.

## Shipped in v2.9.0: LAN Mesh Cache Federation & Peer Streaming

- Continuous mDNS peer table with 0ms miss-path snapshots.
- Scatter-gather first-responder streaming with cancellation.
- Digest-verified imports + donor concurrency governance.

## Shipped in v2.8.0: Network Boundary Hardening Follow-Through & Resource Governance

- Full cross-platform network egress boundary: Seatbelt verbs,
  app-scoped WFP, privileged nftables attach.
- Configurable reservation ceilings + transfer pricing.
- Per-request `-32602` enforcement of configured limits.

## Shipped in v2.7.0: MCP Dynamic Resource Reservations

- Versioned reservation envelopes with priority preemption.
- Budget-gated spend ledger + SHA-256 audit trail.
- Expiry watchdog with instant headroom reclamation.

## Shipped in v2.6.0: Windows WFP Egress Filtering & Universal Network Boundary

- Dynamic WFP session with 11 ALE connect filters on native Windows.
- Three-way egress parity suite; eBPF JEQ32 + v6 walk fixes.
- Job-scoped `EgressGuard` with fail-closed canary verification.

## Shipped in v2.5.0: Mobile Worker & Hardware Resilience

- MicroVM graceful teardown, cross-platform power interception.
- Pre-sleep quiesce, resume reconciliation, clamshell wake lock.

## Shipped in v2.4.0: Strict Everywhere, macOS Parity & Windows Security

- Full-chain strict, macOS coordinator Seatbelt, Windows DACLs.
- Double-start prevention, ledger spend gate, live audit trail.

## Shipped in v2.3.0: Strict Sandbox Mode

- `--strict` flag, config, and env override across exec/doctor/start.
- macOS Seatbelt detection fix for local execution.

## Shipped in v2.2.0: Windows Hardening

- Win32 topology, named-pipe IPC + doctor probe, native stop.
- Live `top` gauges with a console loop; zero doc warnings.

## Shipped in v2.1.0: Tier-1 In-Guest Dispatch

- Host listens on `<uds>_<port>`; agent runs as guest `/init`.
- Live harness executes in-guest and asserts exit 0 on real KVM.

## Shipped in v2.0.1: Firecracker Framing Fix

- `put_inner` frames responses; keep-alive no longer hangs Tier-1.
- Live KVM harness verified green on real hardware.

## Shipped in v2.0.0: Windows Job Objects Governor

- `governor::windows`: sensor, RAII job manager, 9/5/1 weights.
- Worker trees auto-contained; `doctor` reports governor active.

## Shipped in v1.9.1: Seatbelt TMPDIR + Doctor Verdict

- Profile allows writes to system temp dirs + `$TMPDIR`.
- `doctor` reports `active (Seatbelt)` when the facility probes working.

## Parked: macOS Tier-1 microVM (was v1.10.0)

Live Virtualization.framework guests are parked, not cancelled. Two
independent blockers, both verified against primary sources: GitHub
closed nested virtualization for Apple Silicon hosted runners as
not-planned (`actions/runner-images#13505`), so `kern.hv_support` is
0 on `macos-latest` and a VZ guest cannot boot in CI — shipping it
would violate "CI proves what ships"; and the framework mandates the
`com.apple.security.virtualization` entitlement, against the
zero-entitlements invariant. Re-entry when either GitHub enables
nested virt or the project accepts a self-hosted Mac for Tier-1
verification. The macOS track resumes at Tier-2 Seatbelt (✅) as the
isolation story; the Windows governor (v2.0.0) shipped first because
it is fully provable on hosted runners.

## Shipped in v1.9.0: macOS Seatbelt Tier-2

- `seatbelt.rs`: sandbox_check nesting guard, in-memory profile builder.
- Tier-2 on macOS: Seatbelt confinement with soft-fail (no entitlements).

## Shipped in v1.8.1: Native Windows CI

- `windows-native` job: fmt, clippy, full test suite, install.ps1 smoke.
- POSIX test triage (platform argv pairs, cfg gates), LF gitattributes.

## Shipped in v1.8.0: Native Windows Tier-3 MVP

- `cfg(windows)` shims with loud unsupported logging; MinGW cross job.
- `install.ps1`, `docs/windows.md`, platform badge + support table.

## Shipped in v1.7.2: WSL2 Supported Path

- `docs/windows.md`, installer preflights, `wsl2-smoke` CI job.
- `doctor` reports WSL2 identity + systemd readiness.

## Shipped in v1.7.1: Supply Chain, Hardening & Documentation Truth

- `deny.toml` + audit CI gate, `--locked` releases, minimal tokio.
- IPv6 extension-header walk, SAFETY docs, spec alignment.

## Shipped in v1.7.0: Per-Repo Cache Isolation & Doctor NAT Diagnostics

- Scoped proxy routes + store indices; slug injection on both paths.
- `doctor` reports reflexive address + NAT class (never fails offline).

## Shipped in v1.6.0: NAT Traversal for WAN Peers via STUN

- Zero-dependency RFC 5389 client; hole-punching via the WG handshake.
- Hermetic NAT simulation gates (cone + symmetric) in CI.

## Shipped in v1.5.0: macOS Apple Silicon & Darwin QoS Portability

- Workspace compiles for both Apple targets; QoS pins CI to E-cores.
- launchd installer, macOS CI + release assets, hermetic QoS tests.

## Shipped in v1.4.0: WAN Peer WireGuard Execution Transport

- Coordinator dispatches to `active` peers over Noise-encrypted UDP.
- Join-announce onboarding, donor caps, leases, loopback gates.

## Shipped in v1.3.1: Zero-Flake Hardening & Test Harness

- Transient spawn retry, zero doc warnings, opt-in live-KVM harness.
- No behavior change beyond reliability; patch release.

## Shipped in v1.3.0: Tier-1 vsock Guest Dispatch

- `exec --driver microvm` runs workloads via the in-guest agent over
  vsock (shared NDJSON protocol, streamed stdio, exit codes).
- UDS loopback tests are the CI gates; live KVM boots stay manual-only.

## Shipped in v1.2.0: Real `runner init` Onboarding

- `runner init` writes `config.toml`, merges idempotently, stores
  `--token` in the 0600 env file, and prints next steps.
- Unparsable configs fail closed; report text never contains secrets.

## Shipped in v1.1.0: Daemon IPC Convergence & Zero-Panic Hardening

- MCP tools converge onto live daemon state over IPC, with local
  fallback when the daemon is unreachable.
- Zero production panic paths under `panic = "abort"` (audited).
- Federation posture: the operator runs a single laptop plus
  GitHub Codespaces (cloud WAN); RFC 6762 mDNS does not cross
  WAN boundaries, so the loopback two-proxy seam tests in
  `tests/test_mesh_cache_federation.rs` are the authoritative
  federation gate in CI and development — physical multi-PC
  testing never blocks a release.

## v1.0.0 GA (shipped)

- Schema-freeze tests green with zero doc drift; asset smoke
  green on every tag (plus release-binary execution smoke).
- Doctor-clean install; zero known Fail-default doctor paths.
- Federation gate: two-proxy loopback seam tests are
  authoritative (single laptop + Codespaces WAN cannot route
  link-local mDNS; physical two-laptop Wi-Fi does not block GA).
- WAN peer WireGuard transport stays a post-v1.0 enterprise
  extension (shipped in v1.4.0); routing remains fail-closed.

## Shipped in v1.0.0: GA Hardening & Production Polish

- Release-binary execution smoke; CI OS matrix (22.04 + latest).
- Installer fail-closed checksums, `--uninstall`, macOS early exit.
- Panic elimination: forge skips, eBPF `Result`, signal fallback.
- `runner throttle` CLI + hidden-command docs + format-truth fix.

## Shipped in v0.9.0: v1.0 Release Candidate

- Hermetic test isolation (TempDir nonces); `auth status` masked.
- Provider rotation guidance; CLI/MCP JSON schema freeze.

## Shipped in v0.8.0: Production Diagnostics & GA Readiness

- `doctor` covers cache, workstation guards, and AFK (Pass/Warn only).
- Installer/asset smoke tests; MCP `diagnose` shares doctor output.
- ROADMAP reverse-chronological order + v1.0 horizon draft.

## Shipped in v0.7.0: Workstation Autonomy, Background Cache TTL & Routing Hardening

- AFK Boost: loginctl idle probing (auto/always/never) + status visibility.
- Background cache TTL sweep (creation-age eviction, hourly).
- WAN routing fail-closed with same-tick cloud fallback.

## Shipped in v0.6.0: Mesh Cache Federation & Workstation Safety

- mDNS P2P LAN cache sharing across machines on one network.
- Thermal guard (CPU throttle past 85°C) + battery drain guard.

## Shipped in v0.5.2: Daemon Resilience, Memory Safety & Doc Truth

- Bounded output capture + streaming cache downloads.
- Index persistence optimization + shutdown flush.
- README truth synchronization.

## Shipped in v0.5.1: MCP Cache Stats Patch

- `get_cache_stats` routed through daemon IPC (live counters).
- Hardened TCP reachability test against port-reuse races.

## Shipped in v0.5.0: Transparent LAN Cache Proxy

- `ACTIONS_CACHE_URL` proxy server + content-addressed store.
- Worker injection + `runner cache` operator CLI.
- Cache visibility across IPC/MCP/dashboard/health.

## Shipped in v0.4.5: Cloud Money Safety

- Fail-closed spend ledger enforcement.
- Startup orphan reconciliation + always-run watchdog.
- Provision-failure recovery + job cleanup.

## Shipped in v0.4.4: Multi-Forge Hardening

- Atomic slot reservation + namespaced job lifecycle.
- Broadcast wakeups for all forge loops.
- Sandboxed git checkout before forge scripts.
- Per-forge health over IPC/MCP/CLI + doc truth.

## Shipped in v0.4.3: Multi-Forge Daemon Wiring

- GitLab CI + Bitbucket Pipelines coordinator loops.
- Provider-namespaced in-flight deduplication.
- `runner auth` credentials for all forges.

## Shipped in v0.4.2: Stability & In-Flight Dedup

- Fixed coordinator startup abort with cloud bursting enabled.
- In-flight job deduplication across poll ticks.
- Dynamic cloud provider resolution (DigitalOcean / Render).
- Documentation synchronized with the shipped product.

## Shipped in v0.4.1: Spend Ledger, eBPF IHL & Mock Harness

- Persistent spend ledger with hard budget stops.
- Dynamic eBPF IHL walking (IP options correct).
- Mock cloud lifecycle harness (no credentials).

## Shipped in v0.4.0: MCP Expansion, Dashboard & Cloud Watchdog

- MCP expansion to 10 agent-native tools (`AgentTools` trait).
- Embedded web dashboard + enriched `/health`.
- 5-minute scale-to-zero cloud watchdog + `runner cloud` CLI.

## Explicit non-goals

Rejected to protect runner's core identity (see v0.4.1 planning):

- Tetragon runtime enforcement (external daemon dependency).
- AWS Nitro Enclaves / confidential-compute tiers.
- MCP Streamable HTTP transport (stdio stays the agent surface).
- Hosted control-plane SaaS; the control plane remains embeddable
  and self-hosted.
- Bazel REAPI gRPC (the optional REAPI-free HTTP/WebDAV `PUT`/`GET`
  route on the LAN proxy covers CAS without the gRPC surface).
- Embedded compiler wrappers (caching stays a proxy concern, never
  a toolchain shim).
- FUSE filesystems (CoW snapshots and the LAN proxy cover warm
  baselines without kernel filesystems).
- Bare-metal PXE boot orchestration (burst stays REST drivers plus
  a generic webhook hook).

//! `runner` CLI entrypoint: host supervisor controls for humans and agents.

mod background;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use runner_cli::coordinator::spawn_coordinator_with_gate;
use runner_core::config::{load_env_file, DonorConfig, PeerRecord, RunnerConfig};
use runner_core::governor::supervisor::{new_shared_state, run_supervisor};
use runner_core::ipc::{ipc_call, ipc_call_with, resolve_sock_path, IpcServer};
use runner_core::mcp::server::McpServer;
use runner_core::mcp::tools::ToolContext;
use runner_core::mesh::invite::{
    generate_secret_hex, parse_size_mb, parse_ttl_secs, secret_from_hex, InviteAuthority,
    InviteCaps, InviteRole, InviteToken,
};
use runner_core::mesh::peer::generate_keypair;
use runner_core::pidfile::{
    lock_path_for, process_alive, read_pid, remove as remove_pidfile, resolve_pid_path,
    signal_daemon, write_current_pid, DaemonLock,
};
use runner_core::status::status_report;

// Main-thread stack for the CLI on every target. Windows defaults the OS
// main thread to 1 MiB while the dispatch future below is large, so the
// entrypoint spawns a named thread with this size (matching the 8 MiB
// Linux/macOS default) instead of running on the OS main thread.
const CLI_STACK_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "runner",
    version,
    about = "Zero-freeze GitHub Actions runner supervisor"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize host configuration (writes config, seeds layout)
    Init {
        #[arg(long)]
        org: Option<String>,
        /// Repository slug (`owner/name`) for coordinator queue polling
        #[arg(long)]
        repo: Option<String>,
        /// GitHub token: stored in the 0600 env file, never printed
        #[arg(long)]
        token: Option<String>,
    },
    /// Start the coordinator daemon (governor loop + IPC socket)
    Start {
        /// Run in the foreground for systemd or another supervisor
        #[arg(long, alias = "daemon")]
        foreground: bool,
        /// Refuse to start when Tier-2 sandboxing is unavailable
        #[arg(long, default_value_t = false)]
        strict: bool,
        /// Fleet selection default: best-fit (lowest-qualifying node/device
        /// first), max-headroom (roomiest first), or local-first (local when
        /// it qualifies). Overrides [coordinator] selection_policy; per-job
        /// policy-* labels override this. Unset means best-fit.
        #[arg(long)]
        selection_policy: Option<String>,
    },
    /// Stop the daemon (SIGTERM, graceful; --force for SIGKILL)
    Stop {
        #[arg(long)]
        graceful: bool,
        #[arg(long)]
        force: bool,
    },
    /// Real-time health, slots, and jobs (spec section 4.2)
    Status {
        #[arg(long, default_value = "human")]
        format: String,
    },
    /// Start the MCP server for AI agents
    Mcp {
        #[arg(long, default_value = "stdio")]
        transport: String,
        #[command(subcommand)]
        command: Option<McpCommands>,
    },
    /// Start the enterprise web control plane (fleet API + OIDC SSO)
    Server {
        /// Listen address, e.g. 127.0.0.1:8080
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// OIDC issuer base URL (enables SSO with client id/secret)
        #[arg(long)]
        oidc_issuer: Option<String>,
        /// OIDC client id
        #[arg(long)]
        client_id: Option<String>,
        /// OIDC client secret
        #[arg(long)]
        client_secret: Option<String>,
        /// Pre-shared fleet API bearer (generated when absent)
        #[arg(long)]
        token: Option<String>,
        /// Allow a non-loopback plain-HTTP bind
        #[arg(long, default_value_t = false)]
        allow_insecure_remote: bool,
    },
    /// Serve the local web console and open it in a browser
    #[command(alias = "ui")]
    Dashboard {
        /// Run in the foreground for systemd or another supervisor
        #[arg(long)]
        foreground: bool,
        /// Listen address, e.g. 127.0.0.1:8080
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// Override the port in --listen
        #[arg(long)]
        port: Option<u16>,
        /// Serve without opening a browser
        #[arg(long, default_value_t = false)]
        no_open: bool,
        /// Pre-shared console bearer token (generated when absent)
        #[arg(long)]
        token: Option<String>,
        /// Allow a non-loopback plain-HTTP bind
        #[arg(long, default_value_t = false)]
        allow_insecure_remote: bool,
    },
    /// Federated mesh controls
    Mesh {
        #[command(subcommand)]
        command: MeshCommands,
    },
    /// Join a mesh with an invitation token
    Join {
        token: String,
        /// Coordinator endpoint (host:port) for join-announce
        #[arg(long)]
        coordinator: String,
        /// Coordinator WireGuard public key (printed by `mesh invite`)
        #[arg(long)]
        coordinator_pubkey: String,
        /// Physical-host id override for 5-PC slot dedup (a WSL2
        /// guest passes the Windows host id to share one slot;
        /// unset senses the OS machine id)
        #[arg(long)]
        attach_host: Option<String>,
        /// Node provenance: own-hardware (default) or
        /// managed-cloud (burst VMs, exempt from the 5-PC cap)
        #[arg(long, default_value = "own-hardware")]
        origin: String,
    },
    /// Manage the systemd user service (install/status/stop/start/uninstall)
    Service {
        #[command(subcommand)]
        command: ServiceCommands,
    },
    /// Store provider credentials in the local secrets file
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },
    /// Verify the tamper-evident audit trail
    Audit {
        #[command(subcommand)]
        command: AuditCommands,
    },
    /// Latency and throughput of local CI paths
    Bench {
        /// Samples per suite
        #[arg(long, default_value_t = 25)]
        iterations: u32,
        /// Untimed iterations discarded before the timed samples
        #[arg(long, default_value_t = 3)]
        warmup: u32,
        /// Keep sampling until this many seconds have elapsed (0 disables)
        #[arg(long, default_value_t = 0)]
        soak_secs: u64,
        /// `all`, or a comma-separated list of `cow`, `cas`, `flake`, `ha`, `proxy`
        #[arg(long, default_value = "all")]
        suite: String,
        /// `text`, `json`, or `markdown`
        #[arg(long, default_value = "text")]
        format: String,
        /// Also write the report to this path
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// Save this run (with raw samples) as a JSON baseline
        #[arg(long)]
        save: Option<std::path::PathBuf>,
        /// Compare this run against a saved baseline; exits nonzero
        /// on regression (median gate + Mann-Whitney U significance)
        #[arg(long)]
        compare: Option<std::path::PathBuf>,
        /// Median slowdown percent that gates a suite as regressed
        #[arg(long, default_value_t = 10.0)]
        max_regression_pct: f64,
    },
    /// Offline license activate, status, and clear
    License {
        #[command(subcommand)]
        command: LicenseCommands,
    },
    /// Inspect fleet policy ceilings and gates
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    /// Live terminal monitor: PSI gauges, governor weight, jobs, fleet
    Top {
        /// Redraw cadence in milliseconds (clamped 100..60000)
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        /// Print a single snapshot and exit (scripts/CI)
        #[arg(long, default_value_t = false)]
        once: bool,
    },
    /// Listen for CI webhooks and dispatch instantly (HMAC-verified)
    Listen {
        /// TCP port to bind
        #[arg(long, default_value_t = 9898)]
        port: u16,
        /// HMAC webhook secret (or RUNNER_WEBHOOK_SECRET)
        #[arg(long)]
        secret: Option<String>,
    },
    /// Force the governor weight down for a duration (never freezes)
    Throttle {
        /// Throttle level: warning (weight 25), critical or high (weight 1)
        #[arg(long, default_value = "warning")]
        level: String,
        /// Override duration in minutes
        #[arg(long, default_value_t = 15)]
        duration: u64,
    },
    /// Diagnose system readiness (kernel, cgroups, sandboxes, daemon, MCP)
    Doctor {
        /// Also validate enterprise policy loading and audit continuity
        #[arg(long, default_value_t = false)]
        enterprise: bool,
        /// Also probe egress compliance (metadata/LAN blocked, HTTPS allowed)
        #[arg(long, default_value_t = false)]
        egress: bool,
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
        /// Treat sandbox-guardrail warnings as fatal errors
        #[arg(long, default_value_t = false)]
        strict: bool,
        /// Print the storage health report as JSON instead of checks
        #[arg(long, default_value_t = false)]
        storage_json: bool,
    },
    /// Probe host memory telemetry and placement tier
    MemoryProbe {
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Provider credential and connectivity checks
    Provider {
        #[command(subcommand)]
        command: ProviderCommands,
    },
    /// Manage the git pre-commit hook (zero-freeze via runner exec)
    Hook {
        #[command(subcommand)]
        command: HookCommands,
    },
    /// Manage ephemeral cloud burst workers via the daemon
    Cloud {
        #[command(subcommand)]
        command: CloudCommands,
    },
    /// Inspect and manage the LAN cache proxy via the daemon
    Cache {
        #[command(subcommand)]
        command: CacheCommands,
    },
    /// Inspect and terminate agent swarms via the daemon
    Swarm {
        #[command(subcommand)]
        command: SwarmCommands,
    },
    /// Pull, list, and prune OCI container images in the local layer cache
    Image {
        #[command(subcommand)]
        command: ImageCommands,
    },
    /// Checkpoint and roll back working trees with copy-on-write snapshots
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommands,
    },
    /// Manage persistent named sandbox machines for agents
    Machine {
        #[command(subcommand)]
        command: MachineCommands,
    },
    /// Execute a command locally inside the zero-freeze sandbox
    Exec {
        /// Command and arguments to execute
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
        /// Bypass user namespace sandboxing (run directly with cgroup governance)
        #[arg(long, default_value_t = false)]
        no_sandbox: bool,
        /// Maximum execution timeout in minutes
        #[arg(long, default_value_t = 60)]
        timeout_mins: u64,
        /// Isolation tier: process (community namespaces), microvm (enterprise Firecracker), or container (OCI runtime tier)
        #[arg(long, default_value = "process")]
        driver: String,
        /// Fail closed instead of running unsandboxed when Tier-2 is unavailable
        #[arg(long, default_value_t = false)]
        strict: bool,
        /// Container image (container tier; falls back to [sandbox.container] default_image)
        #[arg(long)]
        image: Option<String>,
        /// Container tier: isolate networking to loopback only
        #[arg(long, default_value_t = false)]
        no_network: bool,
        /// Container bind mount host:container[:ro] (repeatable; container tier)
        #[arg(short, long)]
        volume: Vec<String>,
        /// Container CDI device request (repeatable): all, kind=name, or a bare name
        #[arg(long)]
        gpu: Vec<String>,
        /// Container tier: expose /dev/kvm (char 10:232, verified)
        #[arg(long, default_value_t = false)]
        kvm: bool,
        /// Device selection among qualifying local GPUs: best-fit (default,
        /// smallest fitting card), max-headroom (roomiest card), or
        /// local-first (same as best-fit on one host). Process tier only.
        #[arg(long)]
        selection_policy: Option<String>,
        /// Constrain the command to one GPU SKU (h100, rtx-4090, t4, ...;
        /// see status --format json for local inventory). Fails closed when
        /// no local card with that SKU qualifies. Process tier only
        /// (container tier uses --gpu CDI requests).
        #[arg(long)]
        gpu_sku: Option<String>,
        /// Pin N local GPU cards for the command (CUDA_VISIBLE_DEVICES
        /// lists all N). Fails closed when fewer than N local cards
        /// qualify (never a smaller pin) and on 0. Process tier only
        /// (container tier uses --gpu CDI requests).
        #[arg(long)]
        gpu_count: Option<u32>,
    },
}

#[derive(Debug, Subcommand)]
enum MeshCommands {
    /// Mint a signed invitation token for a trusted peer node (friends & family)
    Invite {
        #[arg(long, default_value = "donor")]
        role: String,
        #[arg(long, default_value = "4")]
        max_cores: u32,
        #[arg(long, default_value = "8G")]
        max_ram: String,
        #[arg(long, default_value = "7d")]
        ttl: String,
        #[arg(long, default_value = "peer")]
        name: String,
    },
    /// List connected WAN peers and cloud nodes (via daemon IPC)
    List {
        #[arg(long, default_value = "human")]
        format: String,
        /// Also browse the LAN for advertised peers (2s mDNS probe)
        #[arg(long)]
        lan: bool,
    },
    /// Revoke a WAN peer by node id (config + live daemon), freeing its 5-PC slot
    Revoke {
        /// Node id to revoke (see `mesh list`)
        node_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceCommands {
    /// Write the user unit, enable it, and start the daemon
    Install,
    /// Show systemctl status of the user service
    Status,
    /// Stop the user service
    Stop,
    /// Start the user service
    Start,
    /// Stop, disable, and delete the user unit
    Uninstall,
}

#[derive(Debug, Subcommand)]
enum AuthCommands {
    /// Store the GitHub token (prompts when --token is omitted)
    Github {
        /// Token value (prefer piping; never pass via shared shell history on multi-user hosts)
        #[arg(long)]
        token: Option<String>,
    },
    /// Store the GitLab runner token (prompts when --token is omitted)
    Gitlab {
        /// Token value (prefer piping; never pass via shared shell history on multi-user hosts)
        #[arg(long)]
        token: Option<String>,
    },
    /// Store Bitbucket OAuth credentials (prompts for omitted values)
    Bitbucket {
        /// OAuth client id
        #[arg(long)]
        client_id: Option<String>,
        /// OAuth client secret
        #[arg(long)]
        client_secret: Option<String>,
    },
    /// Show credential presence per forge (tokens masked, never printed)
    Status,
    /// Sign in with a forge device flow (browser code approval)
    Login {
        /// Forge to sign into (github or gitlab)
        #[arg(default_value = "github")]
        forge: String,
        /// Self-hosted GitLab base URL (gitlab only; beats config)
        #[arg(long)]
        url: Option<String>,
        /// Print the code and URL without opening a browser
        #[arg(long, default_value_t = false)]
        no_browser: bool,
    },
    /// Sign out of device-flow login (one forge, or all when omitted)
    Logout {
        /// Forge name or host to sign out of (all when omitted)
        forge: Option<String>,
    },
    /// Answer git credential requests from device-flow logins.
    ///
    /// Enable with `git config --global credential.helper
    /// '!runner auth git-credential'`. `get` prints the stored
    /// username and device token for known forge hosts (silently
    /// empty otherwise, so git falls through to the next helper);
    /// `store` and `erase` are accepted and ignored (logins are
    /// managed by `runner auth login`). Multi-tenant sub-path logins
    /// additionally require `git config --global
    /// credential.useHttpPath true` (git omits the path attribute
    /// by default, so tenants would never match).
    GitCredential {
        /// Helper operation from git (`get`, `store`, or `erase`)
        operation: String,
    },
}

#[derive(Debug, Subcommand)]
enum ProviderCommands {
    /// Validate credentials and connectivity for one provider
    Test {
        /// Provider name: github|gitlab|bitbucket|local
        provider: String,
    },
}

#[derive(Debug, Subcommand)]
enum HookCommands {
    /// Install a pre-commit hook routing checks through runner exec
    Install {
        /// Check command to run (auto-detected when omitted)
        #[arg(long)]
        cmd: Option<String>,
    },
    /// Remove the runner-managed hook, restoring any backup
    Uninstall,
}

#[derive(Debug, Subcommand)]
enum CloudCommands {
    /// List active cloud nodes with uptime and spend cap
    List {
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Terminate one cloud node by instance id
    Terminate {
        /// Instance id to destroy
        instance_id: String,
    },
    /// Terminate all tracked cloud nodes immediately
    Purge,
}

#[derive(Debug, Subcommand)]
enum CacheCommands {
    /// Show cache entries, size, hits, misses, and bandwidth saved
    Stats {
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Purge cached archives (all, or entries idle longer than N days)
    Clear {
        /// Remove every entry and reset counters
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Remove entries unaccessed for longer than N days
        #[arg(long)]
        older_than: Option<u64>,
    },
    /// List live LAN cache peers from the daemon's peer table
    Peers {
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
}

#[derive(Debug, Subcommand)]
enum SwarmCommands {
    /// List daemon swarms: status, members, pool usage, spend vs cap
    List {
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Terminate a swarm: reclaim slices, abandon jobs, emit events
    Kill {
        /// Swarm session id
        swarm_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum ImageCommands {
    /// Fetch an image manifest and its layers into the local cache
    Pull {
        /// Image reference (registry/repository:tag)
        image: String,
    },
    /// List cached images, layer digests, and disk usage
    List {
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Remove unreferenced layer blobs and stale staging files
    Prune {
        /// Show what would be removed without deleting anything
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Remove cached images, keeping blobs shared with survivors
    #[command(alias = "rmi")]
    Rm {
        /// Image references to remove (repeatable)
        #[arg(required = true)]
        image: Vec<String>,
        /// Skip interactive confirmation
        #[arg(short, long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotCommands {
    /// Capture the working tree into a named snapshot
    Create {
        /// Snapshot name
        name: String,
    },
    /// Restore the working tree to a named snapshot
    Restore {
        /// Snapshot name
        name: String,
        /// Also delete worktree entries absent from the snapshot
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// List snapshots newest-last
    List {
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Delete a named snapshot
    Rm {
        /// Snapshot name
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum MachineCommands {
    /// Create a persistent named machine
    Create {
        /// Machine name ([a-zA-Z0-9][a-zA-Z0-9._-]{0,62})
        name: String,
        /// Sandbox backend: auto (config default), microvm, container, or process
        #[arg(long, default_value = "auto")]
        backend: String,
        /// Workload profile: agent-workspace, cuda-dev, llm-inference,
        /// media-pipeline, or nested-docker
        #[arg(long, default_value = "agent-workspace")]
        profile: String,
        /// Coding-agent harness preset: claude-code, codex, opencode, or muse-cli
        #[arg(long)]
        agent: Option<String>,
        /// Root mode: unprivileged, userns-root, or guest-root
        #[arg(long, default_value = "unprivileged")]
        root: String,
        /// GPU devices for the machine
        #[arg(long, default_value_t = 0)]
        gpu_count: u32,
        /// GPU SKU constraint (h100, rtx-4090, ...); fails closed when unmet
        #[arg(long)]
        gpu_sku: Option<String>,
        /// Virtual CPUs
        #[arg(long, default_value_t = 2)]
        vcpus: u32,
        /// Memory in MiB
        #[arg(long, default_value_t = 2048)]
        mem_mib: u64,
        /// Enable supervised guest service units
        #[arg(long, default_value_t = false)]
        services: bool,
    },
    /// Fork a parent machine into an independent child slot
    Fork {
        /// Parent machine name
        parent: String,
        /// Fork (child) machine name
        fork_name: String,
    },
    /// Execute a command in a machine workspace (all backends)
    Exec {
        /// Machine name
        name: String,
        /// Working directory, relative to the machine workspace
        #[arg(long)]
        cwd: Option<String>,
        /// Execution timeout in seconds
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
        /// Command and arguments to execute
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Transition a machine to running
    Start {
        /// Machine name
        name: String,
    },
    /// Pause a running machine
    Pause {
        /// Machine name
        name: String,
    },
    /// Resume a paused machine
    Resume {
        /// Machine name
        name: String,
    },
    /// Stop a running or paused machine
    Stop {
        /// Machine name
        name: String,
    },
    /// Delete a machine slot
    Rm {
        /// Machine name
        name: String,
    },
    /// Forward a loopback TCP port into a running microvm
    Port {
        /// Machine name
        name: String,
        /// Loopback TCP port to listen on
        local_port: u16,
        /// Guest-side target port (validated nonzero; the UDS leg
        /// always terminates at the guest agent channel)
        guest_port: u16,
        /// Bind address (loopback only; off-host binds refuse)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
    },
    /// Attach to a running machine (endpoints or interactive shell)
    Attach {
        /// Machine name
        name: String,
        /// Print attach endpoints instead of driving a shell
        #[arg(long)]
        endpoints: bool,
        /// Shell for interactive attach (Unix TTY only)
        #[arg(long)]
        shell: Option<String>,
        /// Sleep-proof multiplexed attach (mux/v1 panes, Unix TTY only)
        #[arg(long)]
        mux: bool,
        /// Mux pane to attach (creates one when absent)
        #[arg(long)]
        pane: Option<u16>,
        /// Mux observer: output only, no writes
        #[arg(long)]
        read_only: bool,
        /// Mux claim: revoke any writer lease holder on attach
        #[arg(long)]
        takeover: bool,
    },
    /// List machines
    Ls {
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Inspect one machine
    Inspect {
        /// Machine name
        name: String,
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
}

#[derive(Debug, Subcommand)]
enum McpCommands {
    /// Register the runner MCP server in an agent config (or print the snippet)
    Install {
        /// Agent config target
        #[arg(long, default_value = "generic")]
        target: String,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommands {
    /// Cryptographically verify the SHA-256 chained audit trail
    Verify {
        /// Trail file (default ~/.config/runner/audit.jsonl)
        #[arg(long)]
        file: Option<std::path::PathBuf>,
    },
    /// Export the verified trail as JSONL for SIEM/compliance ingestion
    Export {
        /// Trail file (default ~/.config/runner/audit.jsonl)
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// Export format (only "jsonl" is supported)
        #[arg(long, default_value = "jsonl")]
        format: String,
        /// Output path (default: stdout stream)
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Build and HMAC-sign an in-toto / SLSA provenance statement
    Attest {
        /// Artifact name
        #[arg(long)]
        name: String,
        /// 64 lowercase hex SHA-256 of the artifact
        #[arg(long)]
        digest: String,
        /// MicroVm, Tier2Sandbox, or HostGoverned
        #[arg(long)]
        tier: String,
        /// Rootfs or image digest bound into the sandbox claim
        #[arg(long)]
        rootfs_digest: String,
        /// ebpf, nftables, seatbelt, wfp-package, wfp-app, or none
        #[arg(long)]
        egress_driver: String,
        /// Egress rules were installed
        #[arg(long)]
        enforced: bool,
        /// Host is air-gapped
        #[arg(long)]
        air_gapped: bool,
        /// Number of egress rules installed
        #[arg(long, default_value_t = 0)]
        rules: usize,
        /// Verified OIDC actor (email or subject)
        #[arg(long)]
        actor: Option<String>,
        /// OIDC issuer
        #[arg(long)]
        issuer: Option<String>,
        /// Signed envelope path
        #[arg(long)]
        out: std::path::PathBuf,
        /// Audit trail to append (optional)
        #[arg(long)]
        audit_log: Option<std::path::PathBuf>,
    },
    /// Verify an HMAC-SHA256 provenance envelope
    VerifyStatement {
        /// Signed envelope path
        #[arg(long)]
        file: std::path::PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum LicenseCommands {
    /// Verify a key, then store it. A bad key does not replace the file.
    Activate {
        /// License token. Omit to read one token from stdin.
        #[arg(long)]
        key: Option<String>,
    },
    /// Show tier and claims. The raw token is never printed.
    Status {
        /// `text` or `json`
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Remove the local license file. A symlink is left in place.
    Clear,
}

#[derive(Debug, Subcommand)]
enum PolicyCommands {
    /// Show tenant ceilings, provider gates, and burst restrictions
    Inspect,
    /// Monthly per-tenant cost rollup
    Chargeback {
        /// Limit the rollup to one tenant
        #[arg(long)]
        tenant: Option<String>,
        /// `text`, `json`, or `csv`
        #[arg(long, default_value = "text")]
        format: String,
        /// UTC month `YYYY-MM`. Defaults to the current month.
        #[arg(long)]
        month: Option<String>,
        /// Fleet policy TOML. Defaults to the standard policy path.
        #[arg(long)]
        policy: Option<std::path::PathBuf>,
        /// Chargeback ledger JSON. Defaults to `~/.runner/chargeback.json`.
        #[arg(long)]
        ledger: Option<std::path::PathBuf>,
    },
}

/// Load the mesh signing authority, generating + persisting a secret once.
fn invite_authority(config: &mut RunnerConfig) -> Result<InviteAuthority, String> {
    if config.mesh.secret.is_none() {
        config.mesh.secret = Some(generate_secret_hex());
        config
            .save()
            .map_err(|e| format!("failed to save mesh secret: {e}"))?;
    }
    let hex = config.mesh.secret.clone().unwrap_or_default();
    InviteAuthority::new(secret_from_hex(&hex)?)
}

fn cmd_mesh_invite(role: &str, max_cores: u32, max_ram: &str, ttl: &str, name: &str) -> Result<()> {
    let mut config = RunnerConfig::load_checked().map_err(anyhow::Error::msg)?;
    let authority = invite_authority(&mut config).map_err(|e| anyhow::anyhow!(e))?;
    let token = InviteToken {
        role: role.parse::<InviteRole>().map_err(|e| anyhow::anyhow!(e))?,
        caps: InviteCaps {
            max_cores,
            max_ram_mb: parse_size_mb(max_ram).map_err(|e| anyhow::anyhow!(e))?,
        },
        ttl_secs: parse_ttl_secs(ttl).map_err(|e| anyhow::anyhow!(e))?,
        name: name.to_string(),
    };
    let minted = authority.mint(&token).map_err(|e| anyhow::anyhow!(e))?;
    let keys = runner_core::mesh::peer::ensure_node_keypair(&mut config)
        .map_err(|e| anyhow::anyhow!(e))?;
    config
        .save()
        .map_err(|e| anyhow::anyhow!("failed to save mesh identity: {e}"))?;
    println!("{minted}");
    println!("coordinator pubkey: {}", keys.public_b64);
    eprintln!("invite for {name}: role={role} cores={max_cores} ram={max_ram} ttl={ttl}");
    Ok(())
}

/// Split `host:port` for `--coordinator` (shape only; the daemon
/// resolves DNS when announcing).
fn parse_coordinator_endpoint(raw: &str) -> Result<(String, u16)> {
    let (host, port) = raw
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("coordinator must be host:port, got {raw:?}"))?;
    if host.trim().is_empty() {
        anyhow::bail!("coordinator host is empty");
    }
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow::anyhow!("coordinator port must be 1-65535"))?;
    if port == 0 {
        anyhow::bail!("coordinator port must be 1-65535");
    }
    Ok((host.trim().to_string(), port))
}

async fn cmd_join(
    token: &str,
    coordinator: &str,
    coordinator_pubkey: &str,
    attach_host: Option<String>,
    origin: runner_core::mesh::proto::NodeOrigin,
) -> Result<()> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let payload = InviteAuthority::decode_unverified(token).map_err(|e| anyhow::anyhow!(e))?;
    // Effective physical-host id: explicit override wins (WSL2
    // guests pin the Windows host id); otherwise sense the OS
    // machine id. A WSL2 guest without the override takes its
    // own slot — loud so the operator notices.
    let host_id = match attach_host.clone() {
        Some(id) if !id.trim().is_empty() => id.trim().to_string(),
        _ => runner_core::mesh::peer::stable_host_id(),
    };
    if runner_core::bench::detect_wsl2() && attach_host.is_none() {
        eprintln!(
            "runner: WSL2 detected without --attach-host: this guest takes its own 5-PC slot; \
             re-join with --attach-host <windows-host-id> to share the host slot"
        );
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if now >= payload.expires_at {
        anyhow::bail!("invitation token has expired");
    }
    let (host, port) = parse_coordinator_endpoint(coordinator)?;
    if !runner_core::mesh::peer::valid_public_key(coordinator_pubkey) {
        anyhow::bail!("coordinator public key is not a valid base64 WireGuard key");
    }
    // This host donates *up to* the token caps: persist them so the local
    // supervisor (cgroups weight ladder + AFK boost + slot clamp) enforces
    // donor safety for every foreign job.
    let keys = generate_keypair();
    let node_id = format!(
        "{}-{}",
        payload.name,
        &keys.public_b64[..8.min(keys.public_b64.len())]
    );
    // Local accelerator sense: the initial record advertises real
    // hardware (refreshed every announce round); the donor VRAM cap
    // stays operator-owned (`None` until configured).
    let caps = runner_core::governor::vram::detect_host_capabilities();
    let record = PeerRecord {
        gpu_skus: caps.sku_inventory(),
        gpu_count: std::num::NonZeroU32::new(caps.gpu_count()).map(|n| n.get()),
        node_id: node_id.clone(),
        public_key: keys.public_b64.clone(),
        endpoint: None,
        max_cores: payload.max_cores,
        max_ram_mb: payload.max_ram_mb,
        // No donor cap exists yet at join time, so nothing is
        // advertised (the announce loop re-clamps once the
        // operator configures one).
        max_vram_mb: runner_core::governor::vram::clamp_advertised_vram(
            None,
            caps.advertisable_vram_mb(),
        ),
        capabilities: caps.capabilities,
        status: "joining".to_string(),
        host_id: Some(host_id.clone()),
        node_origin: origin,
        // The coordinator stamps this on accept; the joiner's own
        // copy stays unstamped (never idle-evicts locally).
        last_seen_unix: None,
    };
    let mut config = RunnerConfig::load_checked().map_err(anyhow::Error::msg)?;
    config.donor = Some(DonorConfig {
        max_cores: payload.max_cores,
        max_ram_mb: payload.max_ram_mb,
        max_vram_mb: None,
    });
    if !config.peers.iter().any(|p| p.node_id == node_id) {
        config.peers.push(record.clone());
    }
    // Mesh identity + federation coordinates (0600 file): the daemon
    // announces from these without further operator input.
    config.mesh.node_key = Some(keys.private_b64.clone());
    config.mesh.coordinator = Some(format!("{host}:{port}"));
    config.mesh.coordinator_pubkey = Some(coordinator_pubkey.to_string());
    config.mesh.join_token = Some(token.to_string());
    // Persist only the explicit override (sensing stays live when
    // unset) plus provenance, so restarts keep announcing both.
    config.mesh.host_id = attach_host
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    config.mesh.node_origin = origin;
    config.save()?;
    // Hot-add to a running daemon when present (best effort).
    let sock = resolve_sock_path();
    if sock.exists() {
        let params = serde_json::json!({ "record": record });
        if let Ok(res) = ipc_call_with(&sock, "join", Some(params)).await {
            if res.get("error").is_none() {
                eprintln!("daemon notified: peer {node_id} added");
            }
        }
    }
    println!(
        "joined as {node_id} (donor caps: {} cores, {}MB ram)",
        payload.max_cores, payload.max_ram_mb
    );
    println!("host id: {host_id} (origin {})", origin.name());
    println!("public key: {}", keys.public_b64);
    println!("private key stored in ~/.config/runner/config.toml (0600, never printed again)");
    println!("announcing to coordinator at {host}:{port} within 60s (or restart the daemon)");
    report_nat_diagnostic(&config).await;
    Ok(())
}

/// One-shot NAT diagnostic for `runner join`: prints this host's
/// reflexive mapping when STUN answers (first server only, so a silent
/// network costs at most ~3s). The daemon re-discovers on its own
/// socket at announce time; this never fails the join.
async fn report_nat_diagnostic(config: &RunnerConfig) {
    use runner_core::mesh::stun::{
        discover_reflexive_addr, resolve_stun_servers_filtered, stun_servers, StunCandidateFilter,
        STUN_TIMEOUT,
    };
    let servers = resolve_stun_servers_filtered(
        &stun_servers(&config.mesh),
        &StunCandidateFilter::default(),
        &config.mesh.stun_allowlist,
    )
    .await;
    let Some(server) = servers.first() else {
        return;
    };
    let socket = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
        Ok(socket) => socket,
        Err(e) => {
            eprintln!("NAT diagnostic skipped (no UDP socket: {e})");
            return;
        }
    };
    match discover_reflexive_addr(&socket, *server, STUN_TIMEOUT).await {
        Ok(reflexive) => println!("NAT diagnostic: this host's public mapping is {reflexive}"),
        Err(e) => eprintln!("NAT diagnostic: STUN silent ({e}); the daemon announces anyway"),
    }
}

async fn cmd_mesh_list(format: &str, lan: bool) -> Result<()> {
    if lan {
        let nodes = runner_core::mesh::discovery::LanDiscovery::browse_only(
            std::time::Duration::from_secs(2),
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        if format == "json" {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &nodes
                        .iter()
                        .map(|n| serde_json::json!({
                            "instance": n.instance, "host": n.host, "port": n.port,
                            "addrs": n.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                            "metrics": n.metrics.as_ref().map(|m| serde_json::json!({
                                "cores": m.cores, "ram_mb": m.ram_mb, "slots": m.slots,
                                "cache_port": m.cache_port,
                                "cache_enabled": m.cache_enabled,
                                "node_id": m.node_id,
                            })),
                        }))
                        .collect::<Vec<_>>()
                )?
            );
        } else {
            println!("lan peers: {}", nodes.len());
            for node in &nodes {
                println!("  - {} @ {} ({:?})", node.instance, node.host, node.metrics);
            }
        }
        return Ok(());
    }
    let sock = resolve_sock_path();
    let res = ipc_call(&sock, "peers")
        .await
        .map_err(|_| anyhow::anyhow!("daemon not reachable at {}", sock.display()))?;
    if let Some(err) = res.get("error") {
        anyhow::bail!("daemon error: {err}");
    }
    let result = &res["result"];
    if format == "json" {
        println!("{}", serde_json::to_string_pretty(result)?);
    } else {
        let peers = result["wan_peers"].as_array().cloned().unwrap_or_default();
        let cloud = result["cloud_nodes"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        println!("wan peers: {}", peers.len());
        for peer in &peers {
            println!("  - {} [{}]", peer["node_id"], peer["status"]);
        }
        println!("cloud nodes: {}", cloud.len());
        for node in &cloud {
            println!(
                "  - {} ({}) [{}]",
                node["id"], node["provider"], node["status"]
            );
        }
    }
    Ok(())
}

/// `runner mesh revoke`: drop a peer from the persisted config and
/// hot-remove it from a running daemon (best effort), freeing its
/// 5-PC slot immediately. Unknown ids fail (nothing revoked).
async fn cmd_mesh_revoke(node_id: &str) -> Result<()> {
    let node_id = node_id.trim();
    if node_id.is_empty() {
        anyhow::bail!("node id must not be empty");
    }
    let mut config = RunnerConfig::load_checked().map_err(anyhow::Error::msg)?;
    let before = config.peers.len();
    config.peers.retain(|p| p.node_id != node_id);
    let removed_file = config.peers.len() != before;
    if removed_file {
        config
            .save()
            .map_err(|e| anyhow::anyhow!("failed to save revoked config: {e}"))?;
    }
    let sock = resolve_sock_path();
    let mut removed_daemon = false;
    if sock.exists() {
        let params = serde_json::json!({ "node_id": node_id });
        if let Ok(res) = ipc_call_with(&sock, "mesh_revoke", Some(params)).await {
            removed_daemon = res
                .get("result")
                .and_then(|result| result.get("removed"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
        }
    }
    if !removed_file && !removed_daemon {
        anyhow::bail!("unknown peer {node_id:?}: not in config or daemon");
    }
    println!(
        "revoked {node_id} (config: {}, daemon: {})",
        yes_no(removed_file),
        yes_no(removed_daemon),
    );
    Ok(())
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

/// Embedded webhook listener for daemon mode: shares the coordinator's
/// wake trigger. Missing secret fails closed (listener stays off).
async fn spawn_embedded_listener(
    config: &RunnerConfig,
    state: runner_core::governor::supervisor::SharedState,
) {
    let Some(port) = config.server.listen_port else {
        return;
    };
    let secret = std::env::var("RUNNER_WEBHOOK_SECRET").unwrap_or_default();
    if secret.trim().is_empty() {
        eprintln!("runner: [server] listen_port set but RUNNER_WEBHOOK_SECRET is empty; webhook listener off");
        return;
    }
    let notify = state.read().await.wakeup();
    tokio::spawn(async move {
        if let Err(e) = runner_enterprise::webhook::serve(port, secret, notify).await {
            eprintln!("runner: webhook listener exited: {e}");
        }
    });
}

#[cfg(unix)]
async fn listen_shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    // Registration can fail in restricted containers; degrade to
    // "no signal handling" (SIGKILL still works) instead of aborting.
    let sigint = signal(SignalKind::interrupt()).ok();
    let sigterm = signal(SignalKind::terminate()).ok();
    if sigint.is_none() || sigterm.is_none() {
        eprintln!("runner: signal registration failed; signals ignored (SIGKILL still works)");
    }
    tokio::select! {
        _ = runner_core::governor::supervisor::wait_for_signal(sigint) => {},
        _ = runner_core::governor::supervisor::wait_for_signal(sigterm) => {},
    }
}

/// Windows has no POSIX signals; Ctrl-C is the only shutdown path.
#[cfg(windows)]
async fn listen_shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Standalone `runner listen`: verify webhooks here, wake the daemon over
/// IPC. Runs until SIGINT/SIGTERM.
async fn cmd_listen(port: u16, secret: Option<String>) -> Result<()> {
    use tokio::sync::Notify;

    let secret = secret
        .or_else(|| std::env::var("RUNNER_WEBHOOK_SECRET").ok())
        .unwrap_or_default();
    if secret.trim().is_empty() {
        anyhow::bail!("refusing to listen without a secret (--secret or RUNNER_WEBHOOK_SECRET)");
    }
    let notify = Arc::new(Notify::new());
    let server = tokio::spawn(runner_enterprise::webhook::serve(
        port,
        secret.clone(),
        notify.clone(),
    ));
    let sock_path = resolve_sock_path();
    loop {
        tokio::select! {
            _ = notify.notified() => {
                match ipc_call(&sock_path, "poll_now").await {
                    Ok(_) => eprintln!("runner: daemon woken for instant dispatch"),
                    Err(e) => eprintln!("runner: daemon unreachable over IPC ({e}); event dropped"),
                }
            }
            _ = listen_shutdown() => break,
        }
    }
    server.abort();
    eprintln!("runner: listener stopped");
    Ok(())
}

/// Double-start verdict for a pidfile: refuse when the recorded PID
/// is alive, reap when dead, boot when absent or unreadable (a torn
/// write heals when this boot records its own PID).
enum BootPidAction {
    AlreadyRunning(u32),
    ReapStale(u32),
    Proceed,
}

fn check_double_start(pid_path: &std::path::Path) -> BootPidAction {
    match read_pid(pid_path) {
        Ok(pid) if process_alive(pid) => BootPidAction::AlreadyRunning(pid),
        Ok(pid) => BootPidAction::ReapStale(pid),
        Err(_) => BootPidAction::Proceed,
    }
}

/// Power-transition audit trail: the supervisor loop owns the
/// latch and flush (runner-core cannot depend on runner-enterprise
/// without a cycle), while this task records the same transitions.
/// Best-effort throughout; a missing watcher simply spawns nothing.
fn spawn_power_audit_task(
    power_rx: Option<tokio::sync::broadcast::Receiver<runner_core::power::PowerEvent>>,
) {
    use runner_core::power::PowerEvent;
    let Some(mut rx) = power_rx else {
        return;
    };
    tokio::spawn(async move {
        use runner_enterprise::audit::{AuditLog, LogLevel};
        use tokio::sync::broadcast::error::RecvError;
        loop {
            match rx.recv().await {
                Ok(PowerEvent::PreparingSleep { .. }) => {
                    if let Some(mut log) = AuditLog::open_default() {
                        log.append(
                            LogLevel::Info,
                            "power",
                            "host preparing sleep: state flushed, intake halted",
                        );
                    }
                }
                Ok(PowerEvent::Resumed) => {
                    if let Some(mut log) = AuditLog::open_default() {
                        log.append(
                            LogLevel::Info,
                            "power",
                            "host resumed from sleep: intake restored",
                        );
                    }
                }
                Ok(_) => {}
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => break,
            }
        }
    });
}

/// Remove the pid file and socket only after this process holds
/// `runner.lock`. A live daemon's lock leaves both files in place.
fn cleanup_pid_and_sock_after_lock(
    pid_path: &std::path::Path,
    sock_path: &std::path::Path,
) -> Result<bool> {
    match DaemonLock::try_acquire(&lock_path_for(pid_path))? {
        None => {
            eprintln!("runner: daemon lock is held; leaving pid file and socket in place");
            Ok(false)
        }
        Some(_lock) => {
            remove_pidfile(pid_path);
            let _ = std::fs::remove_file(sock_path);
            Ok(true)
        }
    }
}

fn cmd_stop(force: bool) -> Result<()> {
    let pid_path = resolve_pid_path();
    let sock_path = resolve_sock_path();
    let pid = match read_pid(&pid_path) {
        Ok(pid) => pid,
        Err(_) => {
            eprintln!(
                "no pid file at {}; removing stale socket (if any)",
                pid_path.display()
            );
            cleanup_pid_and_sock_after_lock(&pid_path, &sock_path)?;
            return Ok(());
        }
    };
    if !process_alive(pid) {
        eprintln!("stale pid file (pid {pid} not running); cleaning up");
        cleanup_pid_and_sock_after_lock(&pid_path, &sock_path)?;
        return Ok(());
    }
    signal_daemon(pid, force).map_err(|e| anyhow::anyhow!(e))?;
    #[cfg(windows)]
    let signame = "stop signal (TerminateProcess)";
    #[cfg(not(windows))]
    let signame = if force { "SIGKILL" } else { "SIGTERM" };
    eprintln!("sent {signame} to daemon pid {pid}");
    // The supervisor releases its lock on exit, even if its parent has
    // not yet reaped it. Never unlink a replacement daemon's socket.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(_lock) = DaemonLock::try_acquire(&lock_path_for(&pid_path))? {
            anyhow::ensure!(
                !matches!(read_pid(&pid_path), Ok(other) if other != pid),
                "daemon restarted during stop"
            );
            remove_pidfile(&pid_path);
            if let Ok(dir) = background::directory() {
                let user_pid = dir.join("runner.pid");
                if read_pid(&user_pid).ok() == Some(pid) {
                    remove_pidfile(&user_pid);
                }
            }
            if sock_path.try_exists()? {
                std::fs::remove_file(&sock_path)?;
            }
            break;
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "daemon pid {pid} did not exit in 10s, retry with --force"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    eprintln!("daemon stopped");
    if let Some(mut log) = runner_enterprise::audit::AuditLog::open_default() {
        log.append(
            runner_enterprise::audit::LogLevel::Info,
            "daemon",
            "daemon stopped",
        );
    }
    Ok(())
}

/// `runner auth github`: store the GitHub token in the 0600 secrets
/// file (created/updated in place, never logged). The daemon picks it up
/// on restart via env auto-load — no unit editing required.
fn cmd_init(
    config: &RunnerConfig,
    org: Option<String>,
    repo: Option<String>,
    token: Option<String>,
) -> Result<()> {
    use runner_cli::init::{run_init, InitOptions};
    use runner_core::config::{default_env_path, resolve_cache_dir};

    let config_path = RunnerConfig::default_path().context("no HOME for config path")?;
    let env_path = default_env_path().context("no HOME for env path")?;
    let report = run_init(&InitOptions {
        org,
        repo,
        token,
        config_path,
        env_path,
        cache_dir: resolve_cache_dir(&config.cache),
    })
    .map_err(|e| anyhow::anyhow!(e))?;
    print!("{}", runner_cli::init::render_report(&report));
    Ok(())
}

fn cmd_auth_github(token: Option<String>) -> Result<()> {
    use runner_core::auth::{ProviderSlot, TokenStore};

    let token = match token {
        Some(value) => value,
        None => {
            eprint!("GitHub token: ");
            use std::io::Write;
            std::io::stderr().flush().ok();
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            line
        }
    };
    if token.trim().is_empty() {
        anyhow::bail!("no token provided; aborting (nothing written)");
    }
    let store = TokenStore::default_store().context("no HOME for secrets file")?;
    let path = store.set_token(ProviderSlot::Github, token.trim())?;
    println!(
        "github token stored in {} (0600); restart the daemon to apply",
        path.display()
    );
    Ok(())
}

fn prompt_secret(label: &str) -> Result<String> {
    eprint!("{label}: ");
    use std::io::Write;
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn cmd_auth_gitlab(token: Option<String>) -> Result<()> {
    use runner_core::auth::{ProviderSlot, TokenStore};

    let token = match token {
        Some(value) => value,
        None => prompt_secret("GitLab runner token")?,
    };
    if token.trim().is_empty() {
        anyhow::bail!("no token provided; aborting (nothing written)");
    }
    let store = TokenStore::default_store().context("no HOME for secrets file")?;
    let path = store.set_token(ProviderSlot::Gitlab, token.trim())?;
    println!(
        "gitlab token stored in {} (0600); restart the daemon to apply",
        path.display()
    );
    Ok(())
}

async fn cmd_auth_login(
    config: &RunnerConfig,
    forge: &str,
    url: Option<&str>,
    no_browser: bool,
) -> Result<()> {
    use runner_cli::commands::auth::{normalize_forge, open_browser};
    use runner_core::auth::device_flow::{DeviceFlowClient, GITHUB_SCOPES, GITLAB_SCOPES};
    use runner_core::auth::store::AuthStore;

    let forge = normalize_forge(forge).map_err(|e| anyhow::anyhow!(e))?;
    if forge != "gitlab" && url.is_some_and(|u| !u.trim().is_empty()) {
        anyhow::bail!("--url only applies to gitlab login");
    }
    let Some(store) = AuthStore::default_store() else {
        anyhow::bail!("no HOME for secrets file; cannot save login");
    };
    let (client, scopes) = match forge.as_str() {
        "gitlab" => {
            let client_id = config.auth.gitlab_client_id.trim().to_string();
            if client_id.is_empty() {
                anyhow::bail!(
                    "no GitLab OAuth application configured; register one and set [auth] gitlab_client_id"
                );
            }
            let base = url
                .filter(|u| !u.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| config.auth.gitlab_base_url().to_string());
            (
                DeviceFlowClient::gitlab(client_id, &base).map_err(|e| anyhow::anyhow!(e))?,
                GITLAB_SCOPES,
            )
        }
        _ => {
            let client_id = config.auth.github_client_id.trim().to_string();
            if client_id.is_empty() {
                anyhow::bail!(
                    "no GitHub OAuth App configured; register one and set [auth] github_client_id"
                );
            }
            (DeviceFlowClient::github(client_id), GITHUB_SCOPES)
        }
    };
    let credential = client
        .login(
            scopes,
            |code| {
                println!("Enter code {} at {}", code.user_code, code.verification_uri);
                if no_browser {
                    return;
                }
                if open_browser(&code.verification_uri).is_err() {
                    println!("couldn't open a browser; open the URL above manually");
                }
            },
            tokio::time::sleep,
        )
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    store
        .save(&credential)
        .map_err(|e| anyhow::anyhow!("cannot save login: {e}"))?;
    println!(
        "signed in as {} ({} at {})",
        credential.username, credential.forge, credential.host
    );
    Ok(())
}

fn cmd_auth_logout(forge: Option<&str>) -> Result<()> {
    use runner_cli::commands::auth::{logout_all, logout_one};
    use runner_core::auth::store::AuthStore;

    let Some(store) = AuthStore::default_store() else {
        println!("no HOME for secrets file; no credentials configured");
        return Ok(());
    };
    // Local revocation only: public device-flow clients hold no
    // secret, so forge-side revocation is impossible; deleting
    // the stored bearer is the complete sign-out.
    let message = match forge {
        None => logout_all(&store),
        Some(target) => logout_one(&store, target),
    }
    .map_err(|e| anyhow::anyhow!(e))?;
    println!("{message}");
    Ok(())
}

/// `runner auth git-credential`: speak the git helper protocol.
/// Reads one credential block first (blank-line terminated — never
/// to EOF, which would deadlock `git fill`); every runtime path
/// then exits 0, since nonzero aborts git's whole helper chain.
/// Misses and unreadable stores answer empty — the latter with a
/// stderr warning, never silence.
fn cmd_auth_git_credential(operation: &str) -> Result<()> {
    use runner_cli::commands::git_credential::{
        git_credential_lookup, parse_credential_request, read_credential_block,
        render_credential_answer,
    };

    let stdin = std::io::stdin();
    let mut handle = stdin.lock();
    let input = read_credential_block(&mut handle);
    // `store`, `erase`, and future operations: read-only helper.
    if operation != "get" {
        return Ok(());
    }
    let Some(store) = runner_core::auth::store::AuthStore::default_store() else {
        eprintln!("[runner::auth] git-credential: no HOME for secrets file; answering empty");
        return Ok(());
    };
    let request = parse_credential_request(&input);
    if let Some(credential) = git_credential_lookup(&store.load_all(), &request) {
        // Unrenderable values (line breaks) answer empty, exactly
        // like a miss: git falls through to the next helper.
        if let Some(answer) =
            render_credential_answer(&credential.username, credential.access_token.expose())
        {
            print!("{answer}");
        }
    }
    Ok(())
}

fn cmd_auth_status() -> Result<()> {
    use runner_core::auth::{ProviderSlot, TokenStore};

    match runner_core::auth::store::AuthStore::default_store() {
        Some(store) => print!(
            "{}",
            runner_cli::commands::auth::render_multi_status(&store.load_all())
        ),
        None => println!("no HOME for secrets file; no device credentials configured"),
    }
    let Some(store) = TokenStore::default_store() else {
        println!("no HOME for secrets file; no legacy credentials configured");
        return Ok(());
    };
    println!("credentials: {}", store.path().display());
    for (label, slot) in [
        ("github", ProviderSlot::Github),
        ("gitlab", ProviderSlot::Gitlab),
        ("bitbucket client id", ProviderSlot::BitbucketClientId),
        (
            "bitbucket client secret",
            ProviderSlot::BitbucketClientSecret,
        ),
    ] {
        match store.masked_token(slot) {
            Some(masked) => println!("  {label:<24} {masked}"),
            None => println!("  {label:<24} not configured"),
        }
    }
    Ok(())
}

fn cmd_auth_bitbucket(client_id: Option<String>, client_secret: Option<String>) -> Result<()> {
    use runner_core::auth::{ProviderSlot, TokenStore};

    let client_id = match client_id {
        Some(value) => value,
        None => prompt_secret("Bitbucket OAuth client id")?,
    };
    let client_secret = match client_secret {
        Some(value) => value,
        None => prompt_secret("Bitbucket OAuth client secret")?,
    };
    if client_id.trim().is_empty() || client_secret.trim().is_empty() {
        anyhow::bail!("client id and secret are both required; aborting (nothing written)");
    }
    let store = TokenStore::default_store().context("no HOME for secrets file")?;
    store.set_token(ProviderSlot::BitbucketClientId, client_id.trim())?;
    let path = store.set_token(ProviderSlot::BitbucketClientSecret, client_secret.trim())?;
    println!(
        "bitbucket credentials stored in {} (0600); restart the daemon to apply",
        path.display()
    );
    Ok(())
}

/// `runner audit attest`: sign a scoped provenance statement.
fn cmd_audit_attest(
    provenance: runner_enterprise::provenance::Provenance,
    out: &std::path::Path,
    audit_log: Option<std::path::PathBuf>,
) -> Result<()> {
    use runner_enterprise::audit::AuditLog;
    use runner_enterprise::provenance::sign_statement;

    let secret = std::env::var("RUNNER_AUDIT_SECRET").unwrap_or_default();
    let envelope = sign_statement(&secret, &provenance).map_err(|err| anyhow::anyhow!(err))?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(out, serde_json::to_vec_pretty(&envelope)?)?;
    if let Some(path) = audit_log {
        let mut log = AuditLog::open(&path).map_err(|err| anyhow::anyhow!(err))?;
        log.append(
            runner_enterprise::audit::LogLevel::Info,
            "provenance",
            &envelope.to_string(),
        );
    }
    println!("wrote {}", out.display());
    Ok(())
}

/// `runner audit verify-statement`: check HMAC and the SLSA level.
fn cmd_audit_verify_statement(file: &std::path::Path) -> Result<()> {
    use runner_enterprise::provenance::verify_statement;

    let secret = std::env::var("RUNNER_AUDIT_SECRET").unwrap_or_default();
    let text = std::fs::read_to_string(file)?;
    let envelope: serde_json::Value =
        serde_json::from_str(&text).map_err(|err| anyhow::anyhow!("statement json: {err}"))?;
    match verify_statement(&secret, &envelope) {
        Ok(provenance) => {
            println!(
                "ok tier={} level={} subjects={}",
                provenance.sandbox.tier.as_str(),
                provenance.sandbox.tier.slsa_level(),
                provenance.subjects.len()
            );
            Ok(())
        }
        Err(err) => {
            eprintln!("statement rejected: {err}");
            std::process::exit(1);
        }
    }
}

/// Render the `mode:` startup banner (pure, for tests): config
/// profile plus the live license tier, customer, and peer cap.
fn render_mode_banner(
    mode: runner_core::config::ProfileMode,
    status: &runner_enterprise::license::LicenseStatus,
) -> String {
    use runner_core::config::ProfileMode;
    use runner_enterprise::license::LicenseTier;
    let profile = match mode {
        ProfileMode::Local => "community (local)",
        ProfileMode::Enterprise => "enterprise",
    };
    let tier = match status.tier {
        LicenseTier::Community => "community",
        LicenseTier::Team => "team",
        LicenseTier::Enterprise => "enterprise",
    };
    let customer = status
        .customer
        .as_deref()
        .map(|name| format!(" {name}"))
        .unwrap_or_default();
    let cap = runner_enterprise::license::peer_cap_text(status);
    format!("mode: {profile} — license: {tier}{customer} ({cap})")
}

/// Snapshot paid control-plane entitlements from the live
/// license (Community = none, so HA spawn and the HA/OIDC
/// endpoints stay shut).
fn snapshot_entitlements() -> runner_enterprise::control_plane::server::ControlPlaneEntitlements {
    use runner_enterprise::control_plane::server::ControlPlaneEntitlements;
    use runner_enterprise::license::require_current_feature;
    ControlPlaneEntitlements {
        ha: require_current_feature("ha").is_ok(),
        sso: require_current_feature("enterprise").is_ok(),
    }
}

/// Print the `mode:` banner from the live license (a broken
/// verifier environment falls back to Community, never panics).
fn print_mode_banner() {
    use runner_core::config::effective_mode;
    use runner_enterprise::license::{community_fallback, current_status, LicenseVerifier};
    let status = LicenseVerifier::from_env()
        .map(|verifier| current_status(&verifier))
        .unwrap_or_else(|_| community_fallback());
    println!("{}", render_mode_banner(effective_mode(), &status));
}

/// `runner audit verify`: report chain integrity; exit 1 on tamper.
fn cmd_audit_verify(file: Option<std::path::PathBuf>) -> Result<()> {
    use runner_enterprise::audit::{default_audit_path, verify_file};

    print_mode_banner();
    let path = match file {
        Some(path) => path,
        None => default_audit_path().context("no HOME for audit path")?,
    };
    let outcome = verify_file(&path);
    println!("{}", outcome.report());
    if outcome.ok() {
        Ok(())
    } else {
        std::process::exit(1);
    }
}

/// `runner audit export`: stream verified JSONL to stdout or a file.
/// Fails closed (exit 1, nothing written) on any chain tampering.
fn cmd_audit_export(
    file: Option<std::path::PathBuf>,
    format: &str,
    out: Option<std::path::PathBuf>,
) -> Result<()> {
    use runner_enterprise::audit::{default_audit_path, export_trail, ExportError};

    if !format.trim().eq_ignore_ascii_case("jsonl") {
        anyhow::bail!("unsupported audit export format {format:?}: only \"jsonl\"");
    }
    let path = match file {
        Some(path) => path,
        None => default_audit_path().context("no HOME for audit path")?,
    };
    match export_trail(&path) {
        Ok(jsonl) => match out {
            Some(dest) => {
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&dest, jsonl)?;
                println!("audit trail exported to {}", dest.display());
                Ok(())
            }
            None => {
                print!("{jsonl}");
                Ok(())
            }
        },
        Err(ExportError::Absent(path)) => {
            println!(
                "no audit trail at {} yet — nothing to export",
                path.display()
            );
            Ok(())
        }
        Err(ExportError::Tampered(reason) | ExportError::Io(reason)) => {
            // Io here means the verified file vanished mid-export: fail closed too.
            eprintln!("audit export refused: {reason}");
            std::process::exit(1);
        }
    }
}

/// `runner license activate`: verify, then store. A bad token is not written.
fn cmd_license_activate(key: Option<String>) -> Result<()> {
    let token = match key {
        Some(token) => token,
        None => {
            use std::io::Read;
            let mut stdin = String::new();
            std::io::stdin().read_to_string(&mut stdin)?;
            stdin
        }
    };
    let verifier =
        runner_enterprise::license::LicenseVerifier::from_env().map_err(anyhow::Error::msg)?;
    let status = runner_enterprise::license::activate(token.trim(), &verifier)
        .map_err(anyhow::Error::msg)?;
    println!(
        "{}",
        runner_enterprise::license::render_status_text(&status)
    );
    Ok(())
}

/// `runner license status`: tier and claims, never the raw token.
fn cmd_license_status(format: &str) -> Result<()> {
    let verifier =
        runner_enterprise::license::LicenseVerifier::from_env().map_err(anyhow::Error::msg)?;
    let status = runner_enterprise::license::current_status(&verifier);
    let text = match format.trim().to_ascii_lowercase().as_str() {
        "text" => runner_enterprise::license::render_status_text(&status),
        "json" => {
            runner_enterprise::license::render_status_json(&status).map_err(anyhow::Error::msg)?
        }
        other => anyhow::bail!("license format '{other}' must be text or json"),
    };
    print!("{text}");
    Ok(())
}

/// `runner license clear`: remove a regular license file.
fn cmd_license_clear() -> Result<()> {
    runner_enterprise::license::clear().map_err(anyhow::Error::msg)?;
    println!("license cleared");
    Ok(())
}

/// `runner bench`: time cow clone, CAS, flake tracking, and HA hydration.
#[allow(clippy::too_many_arguments)]
async fn cmd_bench(
    iterations: u32,
    warmup: u32,
    soak_secs: u64,
    suite: &str,
    format: &str,
    out: Option<std::path::PathBuf>,
    save: Option<std::path::PathBuf>,
    compare: Option<std::path::PathBuf>,
    max_regression_pct: f64,
) -> Result<()> {
    use runner_core::bench::{
        bench_cas, bench_cow, bench_flake, compare_report_samples, format_sample_comparison,
        load_report, parse_suites, render_report, report_from, save_report, BenchOptions,
        BenchSuite,
    };
    if iterations == 0 {
        anyhow::bail!("iterations must be at least 1");
    }
    if !max_regression_pct.is_finite() || max_regression_pct < 0.0 {
        anyhow::bail!("max-regression-pct must be a finite value >= 0");
    }
    let options = BenchOptions {
        iterations,
        warmup,
        soak_secs,
    };
    let suites = parse_suites(suite).map_err(anyhow::Error::msg)?;
    let mut results = Vec::with_capacity(suites.len());
    for selected in suites {
        let result = match selected {
            BenchSuite::Cow => bench_cow(options).map_err(anyhow::Error::msg)?,
            BenchSuite::Cas => bench_cas(options).map_err(anyhow::Error::msg)?,
            BenchSuite::Flake => bench_flake(options).map_err(anyhow::Error::msg)?,
            BenchSuite::Ha => bench_ha(options).await?,
            BenchSuite::Proxy => runner_sandbox::secret_proxy::bench_proxy_refusal(options)
                .await
                .map_err(anyhow::Error::msg)?,
        };
        results.push(result);
    }
    let report = report_from(results);
    let text = render_report(&report, format).map_err(anyhow::Error::msg)?;
    if let Some(path) = out {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(&path, &text)?;
    }
    print!("{text}");
    if let Some(path) = save.as_ref() {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        save_report(&report, path).map_err(anyhow::Error::msg)?;
    }
    if let Some(path) = compare.as_ref() {
        let baseline = load_report(path).map_err(anyhow::Error::msg)?;
        let verdicts = compare_report_samples(&baseline, &report, max_regression_pct);
        println!("comparison vs {}:", path.display());
        for verdict in &verdicts {
            println!("{}", format_sample_comparison(verdict));
        }
        for base in &baseline.results {
            if !report.results.iter().any(|now| now.name == base.name) {
                println!("{}: only in baseline (skipped)", base.name);
            }
        }
        for now in &report.results {
            if !baseline.results.iter().any(|base| base.name == now.name) {
                println!("{}: only in current run (skipped)", now.name);
            }
        }
        let regressed = verdicts.iter().filter(|verdict| verdict.regressed).count();
        if regressed > 0 {
            anyhow::bail!("{regressed} benchmark regression(s) vs {}", path.display());
        }
    }
    Ok(())
}

async fn bench_ha(
    options: runner_core::bench::BenchOptions,
) -> Result<runner_core::bench::BenchResult> {
    use std::time::Instant;

    for _ in 0..options.warmup {
        hydrate_ha_fleet().await?;
    }
    let mut samples = Vec::new();
    let soak_started = Instant::now();
    loop {
        let enough = samples.len() as u32 >= options.iterations.max(1);
        let soaked = options.soak_secs == 0
            || soak_started.elapsed() >= std::time::Duration::from_secs(options.soak_secs);
        if enough && soaked {
            break;
        }
        let started = Instant::now();
        hydrate_ha_fleet().await?;
        samples.push(started.elapsed());
    }
    Ok(runner_core::bench::summarize("ha", &samples, 0))
}

async fn hydrate_ha_fleet() -> Result<()> {
    use runner_enterprise::control_plane::fleet::{
        FleetRegistry, HeartbeatPayload, RunnerRegistration,
    };
    let fleet = FleetRegistry::new();
    for index in 0..1024 {
        let runner_id = format!("n-{index}");
        fleet
            .register(RunnerRegistration {
                runner_id: runner_id.clone(),
                hostname: format!("h-{index}"),
                capacity: 1,
                supported_providers: vec!["github".to_string()],
                compute_units: None,
                gpu_slice_count: None,
            })
            .await;
        fleet
            .heartbeat(&HeartbeatPayload {
                runner_id,
                cpu_usage: 0.1,
                psi_pressure: 1.0,
                active_jobs: 0,
                compute_units: None,
                gpu_slice_count: None,
            })
            .await
            .map_err(anyhow::Error::msg)?;
    }
    let rows = fleet.export_snapshot().await;
    let standby = FleetRegistry::new();
    let _ = standby.restore_snapshot(&rows).await;
    Ok(())
}

/// `runner policy inspect`: show ceilings, gates, and air-gap status.
/// Team-gated: Community sees the license refusal, not the policy.
fn cmd_policy_inspect(config: &RunnerConfig) -> Result<()> {
    use runner_enterprise::policy::{describe, load_checked, FleetPolicy};

    runner_enterprise::license::require_current_feature("policy").map_err(anyhow::Error::msg)?;
    print_mode_banner();
    let (policy, note) = match runner_enterprise::policy::default_policy_path() {
        Some(path) => load_checked(&path).map_err(anyhow::Error::msg)?,
        None => (
            FleetPolicy::permissive(),
            "no HOME — permissive fleet defaults".to_string(),
        ),
    };
    println!("{note}");
    print!("{}", describe(&policy));
    println!(
        "air-gapped pool restriction: {}",
        if config.security.air_gapped {
            "ENFORCED (cloud bursting refused)"
        } else {
            "off"
        }
    );
    Ok(())
}

/// `runner policy chargeback`: print one UTC month of tenant cost.
/// Team-gated: Community sees the license refusal, not the rollup.
fn cmd_policy_chargeback(
    tenant: Option<String>,
    format: &str,
    month: Option<String>,
    policy: Option<std::path::PathBuf>,
    ledger: Option<std::path::PathBuf>,
) -> Result<()> {
    use runner_enterprise::policy::{load_checked, FleetPolicy};
    use runner_enterprise::spend::{chargeback_document, parse_month_label, ChargebackLedger};

    runner_enterprise::license::require_current_feature("chargeback")
        .map_err(anyhow::Error::msg)?;
    let (year, month) = match month {
        Some(label) => parse_month_label(&label).map_err(anyhow::Error::msg)?,
        None => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            runner_core::mesh::cloud::ledger::year_month(now)
        }
    };
    let policy_path = policy.or_else(runner_enterprise::policy::default_policy_path);
    let policy = match policy_path {
        Some(path) => load_checked(&path).map_err(anyhow::Error::msg)?.0,
        None => FleetPolicy::permissive(),
    };
    let ledger_path = ledger.or_else(runner_enterprise::spend::default_chargeback_path);
    let entries = match ledger_path {
        Some(path) => ChargebackLedger::new(path)
            .load()
            .map_err(anyhow::Error::msg)?,
        None => Vec::new(),
    };
    let document = chargeback_document(&policy, &entries, year, month, tenant.as_deref(), format)
        .map_err(anyhow::Error::msg)?;
    print!("{document}");
    Ok(())
}

/// `runner mcp install`: register the stdio server in an agent config,
/// or print the JSON snippet when the destination is unwritable.
fn cmd_mcp_install(target: &str) -> Result<()> {
    use runner_core::mcp::install::{
        current_exe_string, default_target_path, install_to_file, snippet_json, McpTarget,
    };

    let target = McpTarget::from_name(target).map_err(|e| anyhow::anyhow!(e))?;
    let exe = current_exe_string();
    let path = default_target_path(target);
    match path {
        Some(path) => match install_to_file(&path, &exe) {
            Ok(note) => {
                println!("{note}");
                println!("target: {}", target.name());
                Ok(())
            }
            Err(e) => {
                eprintln!("runner mcp install: {e}; printing snippet instead");
                println!("{}", snippet_json(&exe));
                Ok(())
            }
        },
        None => {
            println!("{}", snippet_json(&exe));
            Ok(())
        }
    }
}

/// `runner doctor`: print the readiness report; exit 1 on any failure.
/// Render one memory-probe text report (pure, for tests).
fn render_memory_probe_text(
    telemetry: &runner_core::governor::memory::MemoryTelemetry,
    tier: runner_core::governor::memory::MemoryTier,
) -> String {
    use runner_core::governor::memory::MemoryTelemetry;
    let MemoryTelemetry {
        total_mb,
        available_mb,
        swap,
        numa,
        ecc_available,
        psi_some_avg10,
        ..
    } = telemetry;
    let commit_pct = runner_core::governor::memory::commit_pct_used(*total_mb, *available_mb);
    let psi = psi_some_avg10.map_or("n/a".to_string(), |value| format!("{value:.2}"));
    format!(
        "memory: {total_mb} MB total, {available_mb} MB available \
         ({commit_pct}% committed), tier {}\n\
         swap: {} MB total, {} MB free, zram [{}], zswap {}\n\
         numa: {} nodes, ecc: {}, psi_some_avg10: {psi}\n",
        tier.name(),
        swap.swap_total_mb,
        swap.swap_free_mb,
        swap.zram_devices.join(", "),
        if swap.zswap_enabled { "on" } else { "off" },
        numa.len(),
        if *ecc_available { "yes" } else { "no" },
    )
}

/// Render one memory-probe JSON report, pretty (pure, for tests).
fn render_memory_probe_json(
    telemetry: &runner_core::governor::memory::MemoryTelemetry,
    tier: runner_core::governor::memory::MemoryTier,
) -> String {
    let commit_pct =
        runner_core::governor::memory::commit_pct_used(telemetry.total_mb, telemetry.available_mb);
    let value = serde_json::json!({
        "tier": tier.name(),
        "total_mb": telemetry.total_mb,
        "available_mb": telemetry.available_mb,
        "free_mb": telemetry.free_mb,
        "commit_pct": commit_pct,
        "swap_total_mb": telemetry.swap.swap_total_mb,
        "swap_free_mb": telemetry.swap.swap_free_mb,
        "zram_devices": telemetry.swap.zram_devices,
        "zswap_enabled": telemetry.swap.zswap_enabled,
        "numa_nodes": telemetry.numa.len(),
        "ecc_available": telemetry.ecc_available,
        "psi_some_avg10": telemetry.psi_some_avg10,
    });
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}

/// `runner memory-probe`: host memory telemetry plus the
/// deterministic fleet placement tier, as text or JSON.
async fn cmd_memory_probe(format: &str) -> Result<()> {
    use runner_core::governor::memory::{classify_memory_tier, detect_memory_telemetry};

    let telemetry = detect_memory_telemetry();
    let tier = classify_memory_tier(&telemetry);
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_memory_probe_text(&telemetry, tier)),
        "json" => println!("{}", render_memory_probe_json(&telemetry, tier)),
        other => anyhow::bail!("unsupported memory-probe format {other:?}: want text|json"),
    }
    Ok(())
}

async fn cmd_doctor(
    config: &RunnerConfig,
    enterprise: bool,
    egress: bool,
    format: &str,
    strict: bool,
    storage_json: bool,
) -> Result<()> {
    use runner_cli::doctor::{apply_strict, overall_ok, render_json, render_text, run_all};

    if storage_json {
        use runner_cli::doctor::{collect_storage_report, render_storage_json};
        let report = collect_storage_report(config);
        println!("{}", render_storage_json(&report));
        if report.healthy {
            return Ok(());
        }
        std::process::exit(1);
    }
    let strict = runner_core::config::is_strict(strict, config);
    if strict {
        eprintln!("[runner doctor] strict mode active: warnings treated as fatal errors");
    }
    let mut checks = run_all(config, enterprise, egress).await;
    if strict {
        // Fail-closed guardrails: sandbox defenses must be proven
        // present, not merely warned about.
        apply_strict(&mut checks);
    }
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_text(&checks)),
        "json" => println!("{}", render_json(&checks)),
        other => anyhow::bail!("unsupported doctor format {other:?}: want text|json"),
    }
    if overall_ok(&checks) {
        Ok(())
    } else {
        std::process::exit(1);
    }
}

/// `runner provider test`: print the connectivity verdict; exit 1 on failure.
async fn cmd_provider_test(provider: &str, config: &RunnerConfig) -> Result<()> {
    use runner_cli::provider::{render, test_provider, ProviderName};

    let name = ProviderName::from_name(provider).map_err(|e| anyhow::anyhow!(e))?;
    let report = test_provider(name, config).await;
    print!("{}", render(&report));
    if report.ok {
        Ok(())
    } else {
        std::process::exit(1);
    }
}

/// `runner hook install`: write the managed pre-commit hook.
fn cmd_hook_install(cmd: Option<&str>) -> Result<()> {
    use runner_cli::hook::{detect_command, install};

    let cwd = std::env::current_dir().context("cannot resolve working directory")?;
    let command = match cmd {
        Some(explicit) => explicit.to_string(),
        None => detect_command(&cwd).ok_or_else(|| {
            anyhow::anyhow!("no check command detected; pass --cmd \"<COMMAND>\"")
        })?,
    };
    let path = install(&cwd, &command).map_err(|e| anyhow::anyhow!(e))?;
    println!(
        "hook installed: {} (runs `{command}` via runner exec)",
        path.display()
    );
    Ok(())
}

/// Current Unix epoch seconds (cloud uptime math).
fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Call one daemon method, mapping transport + RPC errors to anyhow.
async fn daemon_call(method: &str, params: Option<serde_json::Value>) -> Result<serde_json::Value> {
    let sock = resolve_sock_path();
    let res = ipc_call_with(&sock, method, params)
        .await
        .map_err(|_| anyhow::anyhow!("daemon not reachable at {}", sock.display()))?;
    if let Some(message) = runner_cli::cloud::daemon_error(&res) {
        anyhow::bail!("daemon error: {message}");
    }
    Ok(res["result"].clone())
}

/// `runner throttle`: engage a timed governor weight override on the
/// daemon. Text-only output (no JSON contract to freeze).
async fn cmd_throttle(level: &str, duration: u64) -> Result<()> {
    if duration == 0 {
        anyhow::bail!("duration must be > 0 minutes");
    }
    let result = daemon_call(
        "throttle_set",
        Some(serde_json::json!({ "level": level, "duration_minutes": duration })),
    )
    .await?;
    println!(
        "throttle {} engaged: cpu weight {} for {} minutes",
        result["level"].as_str().unwrap_or(level),
        result["cpu_weight"].as_u64().unwrap_or(0),
        result["duration_minutes"].as_u64().unwrap_or(duration),
    );
    Ok(())
}

/// `runner cloud list`: active burst workers with uptime + spend cap.
async fn cmd_cloud_list(format: &str) -> Result<()> {
    use runner_cli::cloud::{parse_list, render_list_json, render_list_text};

    let result = daemon_call("cloud_list", None).await?;
    let list = parse_list(&result, now_epoch_secs());
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_list_text(&list)),
        "json" => println!("{}", render_list_json(&list)),
        other => anyhow::bail!("unsupported cloud list format {other:?}: want text|json"),
    }
    Ok(())
}

/// `runner cloud terminate`: destroy one worker by instance id.
async fn cmd_cloud_terminate(instance_id: &str) -> Result<()> {
    let result = daemon_call(
        "cloud_terminate",
        Some(serde_json::json!({ "instance_id": instance_id })),
    )
    .await?;
    println!(
        "terminated {}",
        result["terminated"].as_str().unwrap_or(instance_id)
    );
    Ok(())
}

/// `runner cloud purge`: destroy every tracked worker immediately.
async fn cmd_cloud_purge() -> Result<()> {
    let result = daemon_call("cloud_purge", None).await?;
    let purged = result["purged"].as_array().cloned().unwrap_or_default();
    let failed = result["failed"].as_array().cloned().unwrap_or_default();
    println!("purged {} node(s)", purged.len());
    for failure in &failed {
        eprintln!("failed: {failure}");
    }
    if !failed.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

/// `runner cache stats`: entries, size, hits, misses, bandwidth saved.
async fn cmd_cache_stats(format: &str) -> Result<()> {
    use runner_cli::cache::{parse_stats, render_stats_json, render_stats_text};

    let result = daemon_call("cache_stats", None).await?;
    let stats = parse_stats(&result);
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_stats_text(&stats)),
        "json" => println!("{}", render_stats_json(&stats)),
        other => anyhow::bail!("unsupported cache stats format {other:?}: want text|json"),
    }
    Ok(())
}

/// `runner cache peers`: live LAN cache peers from the daemon's table.
async fn cmd_cache_peers(format: &str) -> Result<()> {
    use runner_cli::cache::{parse_peers, render_peers_json, render_peers_text};

    let result = daemon_call("cache_peers", None).await?;
    let peers = parse_peers(&result);
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_peers_text(&peers)),
        "json" => println!("{}", render_peers_json(&peers)),
        other => anyhow::bail!("unsupported cache peers format {other:?}: want text|json"),
    }
    Ok(())
}

/// `runner cache clear`: purge archives (all or idle longer than N days).
async fn cmd_cache_clear(all: bool, older_than: Option<u64>) -> Result<()> {
    if !all && older_than.is_none() {
        anyhow::bail!("pass --all or --older-than <days>");
    }
    let result = daemon_call(
        "cache_clear",
        Some(serde_json::json!({ "all": all, "older_than_days": older_than })),
    )
    .await?;
    println!(
        "cleared {} entries ({} freed)",
        result["removed"].as_u64().unwrap_or(0),
        runner_cli::cache::format_bytes(result["freed_bytes"].as_u64().unwrap_or(0)),
    );
    Ok(())
}

/// `runner image pull`: resolve, download, verify, and record one image.
async fn cmd_image_pull(config: &RunnerConfig, image: &str) -> Result<()> {
    use runner_cli::commands::image::{open_store, pull_image};

    let (cache, store) = open_store(config.sandbox.container.cache_dir.as_deref());
    // Opportunistic pre-pull eviction (fail-open: never blocks).
    // Snapshots go first: baselines rebuild locally while blobs
    // re-download.
    let snapshots = runner_sandbox::oci::snapshot::SnapshotCache::beside_layer_cache(&cache);
    let policy = runner_sandbox::oci::gc::GcPolicy::from_config(&config.storage.gc);
    let now = std::time::SystemTime::now();
    runner_sandbox::oci::gc::evict_snapshots_if_pressured(
        &snapshots,
        policy,
        now,
        &cache.live_pins(),
    );
    runner_sandbox::oci::gc::evict_if_pressured(&cache, &store, policy, now);
    let auth_store = runner_core::auth::store::AuthStore::default_store();
    match pull_image(&cache, &store, image, auth_store.as_ref()).await {
        Ok(outcome) => {
            println!(
                "pulled {} ({}, {} layers, {})",
                outcome.reference,
                outcome.manifest_digest,
                outcome.layers,
                runner_cli::cache::format_bytes(outcome.bytes),
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("runner image pull failed: {e}");
            std::process::exit(1);
        }
    }
}

/// `runner image list`: cached images, layer digests, and disk usage.
fn cmd_image_list(config: &RunnerConfig, format: &str) -> Result<()> {
    use runner_cli::commands::image::{
        list_images, open_store, render_list_json, render_list_text,
    };

    let (cache, store) = open_store(config.sandbox.container.cache_dir.as_deref());
    let images = list_images(&store, &cache);
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_list_text(&images)),
        "json" => println!("{}", render_list_json(&images)),
        other => anyhow::bail!("unsupported image list format {other:?}: want text|json"),
    }
    Ok(())
}

/// `runner snapshot create`: checkpoint the enclosing repository.
fn cmd_snapshot_create(name: &str) -> Result<()> {
    use runner_cli::commands::snapshot::{open_workspace_store, render_create_text};
    use runner_core::fs::snapshot::discover_repo_root;

    let store = open_workspace_store().map_err(|e| anyhow::anyhow!(e))?;
    let cwd = std::env::current_dir().map_err(|e| anyhow::anyhow!("{e}"))?;
    let repo = discover_repo_root(&cwd).map_err(|e| anyhow::anyhow!(e))?;
    let meta = store.create(&repo, name).map_err(|e| anyhow::anyhow!(e))?;
    print!("{}", render_create_text(&meta, &repo));
    Ok(())
}

/// `runner snapshot restore`: roll the worktree back to a snapshot.
fn cmd_snapshot_restore(name: &str, force: bool) -> Result<()> {
    use runner_cli::commands::snapshot::{open_workspace_store, render_restore_text};
    use runner_core::fs::snapshot::discover_repo_root;

    let store = open_workspace_store().map_err(|e| anyhow::anyhow!(e))?;
    let cwd = std::env::current_dir().map_err(|e| anyhow::anyhow!("{e}"))?;
    let repo = discover_repo_root(&cwd).map_err(|e| anyhow::anyhow!(e))?;
    let stats = store
        .restore(&repo, name, force)
        .map_err(|e| anyhow::anyhow!(e))?;
    print!("{}", render_restore_text(name, &stats));
    Ok(())
}

/// `runner snapshot list`: show checkpoints newest-last.
fn cmd_snapshot_list(format: &str) -> Result<()> {
    use runner_cli::commands::snapshot::{
        open_workspace_store, render_list_json, render_list_text,
    };

    let store = open_workspace_store().map_err(|e| anyhow::anyhow!(e))?;
    let metas = store.list();
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_list_text(&metas)),
        "json" => println!("{}", render_list_json(&metas)),
        other => anyhow::bail!("unsupported snapshot list format {other:?}: want text|json"),
    }
    Ok(())
}

/// `runner snapshot rm`: delete a named snapshot.
fn cmd_snapshot_rm(name: &str) -> Result<()> {
    use runner_cli::commands::snapshot::{open_workspace_store, render_remove_text};

    let store = open_workspace_store().map_err(|e| anyhow::anyhow!(e))?;
    store.remove(name).map_err(|e| anyhow::anyhow!(e))?;
    print!("{}", render_remove_text(name));
    Ok(())
}

/// `runner machine create`: create a persistent named machine slot.
#[allow(clippy::too_many_arguments)]
fn cmd_machine_create(
    config: &RunnerConfig,
    name: &str,
    backend: &str,
    profile: &str,
    agent: Option<&str>,
    root: &str,
    gpu_count: u32,
    gpu_sku: Option<&str>,
    vcpus: u32,
    mem_mib: u64,
    services: bool,
) -> Result<()> {
    use runner_cli::commands::machine::{
        build_create_spec, open_machine_runtime, render_create_text, MachineCreateOptions,
    };

    let runtime = open_machine_runtime(config).map_err(|e| anyhow::anyhow!(e))?;
    let spec = build_create_spec(
        name,
        &MachineCreateOptions {
            backend,
            profile,
            agent,
            root,
            gpu_count,
            gpu_sku,
            vcpus,
            mem_mib,
            services,
        },
        &config.sandbox.machines,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let record = runtime
        .create_machine(&spec)
        .map_err(|e| anyhow::anyhow!(e))?;
    print!("{}", render_create_text(&record));
    Ok(())
}

/// `runner machine fork`: fork a parent slot into a child slot.
async fn cmd_machine_fork(config: &RunnerConfig, parent: &str, fork_name: &str) -> Result<()> {
    use runner_cli::commands::machine::{open_machine_runtime, render_fork_text};

    let runtime = open_machine_runtime(config).map_err(|e| anyhow::anyhow!(e))?;
    let record = runtime
        .fork_machine(parent, fork_name)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    print!("{}", render_fork_text(parent, &record));
    Ok(())
}

/// `runner machine exec`: run a command for a process-backend
/// machine. Process machines run under the standard sandboxed
/// provider contract (inherited stdio, timeout kill, exit-code
/// propagation); microvm/container machines fail closed because
/// exec needs a live supervisor session, which Phase 3 does not
/// boot. The validated workspace cwd is exported to the child
/// (`RUNNER_MACHINE_WORKSPACE`/`RUNNER_MACHINE_CWD`) since the
/// provider owns the actual process cwd.
async fn cmd_machine_exec(
    config: &RunnerConfig,
    name: &str,
    cwd: Option<&str>,
    timeout_secs: u64,
    command: &[String],
) -> Result<()> {
    use runner_cli::commands::machine::{open_machine_runtime, validate_exec_request};
    use runner_sandbox::machine_runtime::MachineExecOptions;
    use std::io::Write;

    validate_exec_request(name, timeout_secs, command).map_err(|e| anyhow::anyhow!(e))?;
    let runtime = open_machine_runtime(config).map_err(|e| anyhow::anyhow!(e))?;
    let output = match runtime
        .exec_in_machine(
            name,
            &MachineExecOptions {
                argv: command.to_vec(),
                cwd: cwd.map(str::to_string),
                env: Vec::new(),
                timeout: std::time::Duration::from_secs(timeout_secs),
                pty: None,
            },
        )
        .await
    {
        Ok(output) => output,
        Err(e) => {
            eprintln!("machine exec failed: {e}");
            std::process::exit(1);
        }
    };
    std::io::stdout()
        .write_all(&output.stdout)
        .map_err(|e| anyhow::anyhow!("machine exec stdout write failed: {e}"))?;
    std::io::stderr()
        .write_all(&output.stderr)
        .map_err(|e| anyhow::anyhow!("machine exec stderr write failed: {e}"))?;
    std::process::exit(output.code);
}

/// `runner machine start|pause|resume|stop|rm`: lifecycle control.
async fn cmd_machine_control(config: &RunnerConfig, name: &str, action: &str) -> Result<()> {
    use runner_cli::commands::machine::{
        control_action_from_name, open_machine_runtime, render_control_text, render_remove_text,
    };
    use runner_core::fs::machine::{validate_machine_name, MachineControlAction};

    validate_machine_name(name).map_err(|e| anyhow::anyhow!(e))?;
    let action = control_action_from_name(action).map_err(|e| anyhow::anyhow!(e))?;
    let runtime = open_machine_runtime(config).map_err(|e| anyhow::anyhow!(e))?;
    // Load first for the `from` state in the report; the runtime
    // re-validates the transition before acting.
    let from = runtime
        .store()
        .load_machine(name)
        .map_err(|e| anyhow::anyhow!(e))?
        .state;
    let updated = runtime
        .control_persistent_machine(name, action)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    if action == MachineControlAction::Remove {
        print!("{}", render_remove_text(name));
    } else {
        print!("{}", render_control_text(name, from, updated.state));
    }
    Ok(())
}

/// `runner machine port`: forward one loopback TCP port into a
/// running microvm's guest agent channel until Ctrl-C. RBAC
/// posture: the bind is loopback-only (never exposed off-host),
/// the machine must be a running microvm with an online
/// supervisor, and every leg refuses fail-closed.
async fn cmd_machine_port(
    config: &RunnerConfig,
    name: &str,
    local_port: u16,
    guest_port: u16,
    bind: &str,
) -> Result<()> {
    use runner_cli::commands::machine::{open_machine_runtime, validate_port_forward_request};

    let addr = validate_port_forward_request(bind, local_port, guest_port, false)
        .map_err(|e| anyhow::anyhow!(e))?;
    let runtime = open_machine_runtime(config).map_err(|e| anyhow::anyhow!(e))?;
    let vsock_uds = runtime
        .microvm_port_parts(name)
        .map_err(|e| anyhow::anyhow!(e))?;
    drive_port_forward(&addr, name, guest_port, &vsock_uds).await
}

/// Accept loop for one forward: each TCP connection gets one
/// guest session (the guest dials per connection, mirroring
/// attach). Ctrl-C closes the listener and returns.
#[cfg(unix)]
async fn drive_port_forward(
    addr: &std::net::SocketAddr,
    name: &str,
    guest_port: u16,
    vsock_uds: &std::path::Path,
) -> Result<()> {
    use runner_sandbox::vsock::VsockSession;

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow::anyhow!("machine port bind {addr}: {e}"))?;
    println!("forwarding {addr} -> machine {name:?} guest port {guest_port} (Ctrl-C to stop)");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("machine port forward stopped");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted
                    .map_err(|e| anyhow::anyhow!("machine port accept: {e}"))?;
                let uds = vsock_uds.to_path_buf();
                tokio::spawn(async move {
                    match VsockSession::connect(&uds, std::time::Duration::from_secs(30)).await {
                        Ok(mut session) => {
                            match session.proxy(stream).await {
                                Ok((from_guest, to_guest)) => eprintln!(
                                    "machine port {peer} closed ({from_guest}B down, {to_guest}B up)"
                                ),
                                Err(err) => eprintln!("machine port {peer} proxy error: {err}"),
                            }
                            let _ = session.close().await;
                        }
                        Err(err) => {
                            eprintln!("machine port {peer} needs a guest dial: {err}");
                        }
                    }
                });
            }
        }
    }
}

/// No vsock/UDS transport off Unix: refuse without binding.
#[cfg(not(unix))]
async fn drive_port_forward(
    _addr: &std::net::SocketAddr,
    _name: &str,
    _guest_port: u16,
    _vsock_uds: &std::path::Path,
) -> Result<()> {
    anyhow::bail!("unsupported on Windows: vsock transport")
}

/// `runner machine ls`: list machine slots.
fn cmd_machine_ls(config: &RunnerConfig, format: &str) -> Result<()> {
    use runner_cli::commands::machine::{open_machine_runtime, render_list_json, render_list_text};

    let runtime = open_machine_runtime(config).map_err(|e| anyhow::anyhow!(e))?;
    let records = runtime
        .store()
        .list_machines()
        .map_err(|e| anyhow::anyhow!(e))?;
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_list_text(&records)),
        "json" => println!("{}", render_list_json(&records)),
        other => anyhow::bail!("unsupported machine ls format {other:?}: want text|json"),
    }
    Ok(())
}

/// `runner machine inspect`: show one machine slot.
fn cmd_machine_inspect(config: &RunnerConfig, name: &str, format: &str) -> Result<()> {
    use runner_cli::commands::machine::{
        open_machine_runtime, render_inspect_json, render_inspect_text,
    };
    use runner_core::fs::machine::validate_machine_name;

    validate_machine_name(name).map_err(|e| anyhow::anyhow!(e))?;
    let runtime = open_machine_runtime(config).map_err(|e| anyhow::anyhow!(e))?;
    let record = runtime
        .store()
        .load_machine(name)
        .map_err(|e| anyhow::anyhow!(e))?;
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_inspect_text(&record)),
        "json" => println!("{}", render_inspect_json(&record)),
        other => anyhow::bail!("unsupported machine inspect format {other:?}: want text|json"),
    }
    Ok(())
}

/// Mux flags for `machine attach` (bundled: eight loose params
/// would trip the arity lint).
#[derive(Debug, Clone, Copy)]
struct AttachMuxOpts {
    mux: bool,
    pane: Option<u16>,
    read_only: bool,
    takeover: bool,
}

/// `runner machine attach`: endpoints, an interactive shell, or a
/// sleep-proof multiplexed pane (`--mux`).
async fn cmd_machine_attach(
    config: &RunnerConfig,
    name: &str,
    endpoints: bool,
    shell: Option<&str>,
    mux_opts: AttachMuxOpts,
) -> Result<()> {
    use runner_cli::commands::machine::{
        format_state, open_machine_runtime, render_attach_text, should_print_attach_endpoints,
    };
    use runner_core::fs::machine::{validate_machine_name, MachineState};
    use std::io::IsTerminal;

    validate_machine_name(name).map_err(|e| anyhow::anyhow!(e))?;
    let runtime = open_machine_runtime(config).map_err(|e| anyhow::anyhow!(e))?;
    let record = runtime
        .store()
        .load_machine(name)
        .map_err(|e| anyhow::anyhow!(e))?;
    if record.state != MachineState::Running {
        anyhow::bail!(
            "machine '{name}' is not running (state: {}); attach needs a running machine",
            format_state(record.state)
        );
    }
    let workspace = runtime
        .store()
        .root()
        .join(name)
        .join(runner_core::fs::machine::MACHINE_WORKSPACE_SUBDIR);
    if should_print_attach_endpoints(
        record.backend,
        endpoints,
        shell.is_some(),
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    ) {
        print!("{}", render_attach_text(name, &record, &workspace));
        return Ok(());
    }
    let shell = shell.unwrap_or("/bin/sh");
    if mux_opts.mux {
        if record.backend != runner_core::fs::machine::MachineBackend::Microvm {
            anyhow::bail!(
                "machine '{name}' uses the {:?} backend: mux attach needs a microvm",
                record.backend
            );
        }
        return cmd_machine_attach_mux(
            &runtime,
            name,
            shell,
            mux_opts.pane,
            mux_opts.read_only,
            mux_opts.takeover,
        )
        .await;
    }
    cmd_machine_attach_interactive(&runtime, name, record.backend, shell).await
}

/// Interactive attach (Unix): MicroVM backends stream live over
/// the vsock PTY driver; every other backend runs the shell
/// under a backend PTY sized from the host winsize with the
/// host terminal raw under a RAII guard (termios restores
/// unconditionally on drop).
#[cfg(unix)]
async fn cmd_machine_attach_interactive(
    runtime: &runner_sandbox::machine_runtime::MachineRuntime,
    name: &str,
    backend: runner_core::fs::machine::MachineBackend,
    shell: &str,
) -> Result<()> {
    if backend == runner_core::fs::machine::MachineBackend::Microvm {
        return cmd_machine_attach_microvm_streaming(runtime, name, shell).await;
    }
    use runner_sandbox::machine_runtime::{
        host_winsize_pty_spec, MachineExecOptions, PtyTermiosGuard,
    };
    use std::io::Write;

    let guard = PtyTermiosGuard::new(libc::STDIN_FILENO).map_err(|e| anyhow::anyhow!(e))?;
    guard.make_raw().map_err(|e| anyhow::anyhow!(e))?;
    let output = runtime
        .exec_in_machine(
            name,
            &MachineExecOptions {
                argv: vec![shell.to_string()],
                cwd: None,
                env: Vec::new(),
                timeout: std::time::Duration::from_secs(3600),
                pty: Some(host_winsize_pty_spec()),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("machine attach failed: {e}"))?;
    // Restore the host terminal before printing captured output.
    drop(guard);
    std::io::stdout()
        .write_all(&output.stdout)
        .map_err(|e| anyhow::anyhow!("machine attach stdout write failed: {e}"))?;
    std::io::stderr()
        .write_all(&output.stderr)
        .map_err(|e| anyhow::anyhow!("machine attach stderr write failed: {e}"))?;
    Ok(())
}

/// Streaming MicroVM attach (Unix): live stdin bytes forward
/// while output chunks stream back and `SIGWINCH` resizes ride
/// along, all under a raw-terminal RAII guard that restores
/// cooked mode unconditionally on drop — before the final exit
/// diagnostic prints.
#[cfg(unix)]
async fn cmd_machine_attach_microvm_streaming(
    runtime: &runner_sandbox::machine_runtime::MachineRuntime,
    name: &str,
    shell: &str,
) -> Result<()> {
    use runner_sandbox::machine_runtime::{host_winsize_pty_spec, PtyTermiosGuard};
    use runner_sandbox::vsock::{drive_pty_stream_interactive, VsockSession};

    const ATTACH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);
    let (uds, request) = runtime
        .microvm_attach_parts(name, shell, host_winsize_pty_spec(), ATTACH_TIMEOUT)
        .map_err(|e| anyhow::anyhow!(e))?;
    let guard = PtyTermiosGuard::new(libc::STDIN_FILENO).map_err(|e| anyhow::anyhow!(e))?;
    guard.make_raw().map_err(|e| anyhow::anyhow!(e))?;
    let mut session = VsockSession::connect(&uds, std::time::Duration::from_secs(10))
        .await
        .map_err(|e| anyhow::anyhow!("machine attach failed: {e}"))?;
    // The stream borrow ends with this block so the session
    // can close below (failures `?` out through the guard,
    // which still restores the terminal).
    let code = {
        let mut stream = session
            .open_pty_stream(&request)
            .await
            .map_err(|e| anyhow::anyhow!("machine attach failed: {e}"))?;
        let resize_rx = runner_cli::commands::machine::spawn_winch_forwarder();
        // Cancellable fd reader, not `tokio::io::stdin()`: its
        // drop stops the pump thread within one poll lap instead
        // of hanging runtime shutdown in a blocking stdin read.
        let mut stdin = runner_cli::commands::machine::FdPollReader::stdin();
        drive_pty_stream_interactive(
            &mut stream,
            &mut stdin,
            &mut tokio::io::stdout(),
            Some(resize_rx),
            std::time::Duration::from_millis(50),
            ATTACH_TIMEOUT,
        )
        .await
    };
    // Teardown noise must never mask the guest exit code.
    let _ = session.close().await;
    // Restore the host terminal before the exit diagnostic.
    drop(guard);
    let code = code.map_err(|e| anyhow::anyhow!("machine attach failed: {e}"))?;
    if code != 0 {
        eprintln!("machine attach exited with status {code}");
    }
    Ok(())
}

/// Interactive attach has no PTY stack on Windows: fail closed
/// with a pointer at `--endpoints`.
#[cfg(windows)]
async fn cmd_machine_attach_interactive(
    _runtime: &runner_sandbox::machine_runtime::MachineRuntime,
    _name: &str,
    _backend: runner_core::fs::machine::MachineBackend,
    _shell: &str,
) -> Result<()> {
    anyhow::bail!("interactive machine attach needs a Unix TTY; re-run with --endpoints");
}

/// Sleep-proof multiplexed attach (Unix): hello the broker (joining
/// `pane` or spawning `$shell`), optionally take over the writer
/// lease, then drive stdin/stdout with chord detach, debounced
/// resizes, and power-sleep handover until EOF, exit, or timeout.
#[cfg(unix)]
async fn cmd_machine_attach_mux(
    runtime: &runner_sandbox::machine_runtime::MachineRuntime,
    name: &str,
    shell: &str,
    pane: Option<u16>,
    read_only: bool,
    takeover: bool,
) -> Result<()> {
    use runner_sandbox::machine_runtime::{
        host_winsize_pty_spec, AttachSurvivalMode, PtyTermiosGuard,
    };
    use runner_sandbox::vsock::{drive_mux_interactive, MuxExit, MuxSession};

    const ATTACH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);
    let winsize = host_winsize_pty_spec();
    let client_id = format!("cli-{}-{}", name, std::process::id());
    let (uds, hello) = runtime
        .microvm_mux_attach_parts(
            name,
            &client_id,
            winsize.cols,
            winsize.rows,
            pane,
            read_only,
        )
        .map_err(|e| anyhow::anyhow!(e))?;
    let guard = PtyTermiosGuard::new(libc::STDIN_FILENO).map_err(|e| anyhow::anyhow!(e))?;
    guard.make_raw().map_err(|e| anyhow::anyhow!(e))?;
    let (mut session, _) = MuxSession::connect(&uds, std::time::Duration::from_secs(10), &hello)
        .await
        .map_err(|e| anyhow::anyhow!("mux attach failed: {e}"))?;
    // The session borrow ends with this block so teardown below
    // runs through the guard (which still restores the terminal).
    let outcome = async {
        let pane = match pane {
            Some(pane) => pane,
            None => {
                // No pane named: spawn the shell and learn the id
                // from the create resync.
                session
                    .create_pane_wait(
                        winsize.cols,
                        winsize.rows,
                        vec![shell.to_string()],
                        "/".to_string(),
                        Vec::new(),
                    )
                    .await?
            }
        };
        if takeover && !read_only {
            session.takeover(pane).await?;
        }
        let resize_rx = runner_cli::commands::machine::spawn_winch_forwarder();
        let power_rx = AttachSurvivalMode::Resilient.power_channel();
        // Cancellable fd reader wrapped in the chord filter: its
        // drop stops the pump thread, and `Ctrl-\` EOFs the drive
        // (panes survive either way).
        let stdin = runner_cli::commands::machine::FdPollReader::stdin();
        let mut stdin = runner_cli::commands::machine::DetachChordReader::new(stdin);
        let exit = drive_mux_interactive(
            &mut session,
            &mut stdin,
            &mut tokio::io::stdout(),
            runner_sandbox::vsock::MuxDriveConfig {
                pane,
                resize_rx: Some(resize_rx),
                power_rx,
                uds_path: uds.clone(),
                poll: std::time::Duration::from_millis(50),
                overall_timeout: ATTACH_TIMEOUT,
            },
        )
        .await?;
        Ok::<_, String>((exit, stdin.chord_seen(), pane))
    }
    .await;
    // Teardown noise must never mask the attach outcome.
    let _ = session.close().await;
    // Restore the host terminal before the exit diagnostic.
    drop(guard);
    let (exit, chord_seen, pane) =
        outcome.map_err(|e| anyhow::anyhow!("mux attach failed: {e}"))?;
    match exit {
        MuxExit::Detached if chord_seen => {
            eprintln!(
                "mux attach detached (Ctrl-\\); pane {pane} survives; rejoin with --mux --pane {pane}"
            );
        }
        MuxExit::Detached => {
            eprintln!("mux attach detached; pane {pane} survives; rejoin with --mux --pane {pane}");
        }
        MuxExit::Exited(code) => {
            if code != 0 {
                eprintln!("mux attach exited with status {code}");
            }
        }
        MuxExit::PaneGone => {
            anyhow::bail!("mux pane {pane} is gone server-side");
        }
    }
    Ok(())
}

/// Mux attach has no PTY stack on Windows: fail closed with a
/// pointer at `--endpoints`.
#[cfg(windows)]
async fn cmd_machine_attach_mux(
    _runtime: &runner_sandbox::machine_runtime::MachineRuntime,
    _name: &str,
    _shell: &str,
    _pane: Option<u16>,
    _read_only: bool,
    _takeover: bool,
) -> Result<()> {
    anyhow::bail!("mux machine attach needs a Unix TTY; re-run with --endpoints");
}

/// `runner image prune`: drop unreferenced blobs and stale staging files.
fn cmd_image_prune(config: &RunnerConfig, dry_run: bool) -> Result<()> {
    use runner_cli::commands::image::{
        collect_prune_targets, open_store, prune_cache, render_prune_preview, PRUNE_TMP_GRACE,
    };

    let (cache, store) = open_store(config.sandbox.container.cache_dir.as_deref());
    if dry_run {
        let targets = collect_prune_targets(&store, &cache, PRUNE_TMP_GRACE);
        print!("{}", render_prune_preview(&targets));
        return Ok(());
    }
    match prune_cache(&store, &cache, PRUNE_TMP_GRACE) {
        Ok(outcome) => {
            println!(
                "pruned {} blobs ({}) and {} staging files ({})",
                outcome.blobs_removed,
                runner_cli::cache::format_bytes(outcome.blobs_bytes),
                outcome.tmps_removed,
                runner_cli::cache::format_bytes(outcome.tmps_bytes),
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("runner image prune failed: {e}");
            std::process::exit(1);
        }
    }
}

/// `runner image rm`: remove cached images (shared blobs survive).
/// Without `--force`, each target needs an interactive `y`
/// (piped stdin fails closed: EOF skips). Every target is
/// attempted; any failure exits nonzero after the last report.
fn cmd_image_rm(config: &RunnerConfig, images: &[String], force: bool) -> Result<()> {
    use runner_cli::commands::image::{
        confirm_remove_line, open_store, remove_images, render_remove_text,
    };

    let (cache, store) = open_store(config.sandbox.container.cache_dir.as_deref());
    let mut targets = Vec::with_capacity(images.len());
    for image in images {
        if force {
            targets.push(image.clone());
            continue;
        }
        print!("Remove image '{image}'? [y/N] ");
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let confirmed = std::io::stdin().read_line(&mut line).is_ok() && confirm_remove_line(&line);
        if confirmed {
            targets.push(image.clone());
        } else {
            println!("skipped '{image}'");
        }
    }
    let mut failed = false;
    for report in remove_images(&store, &cache, &targets) {
        if report.outcome.is_err() {
            failed = true;
        }
        print!("{}", render_remove_text(&report));
    }
    if failed {
        std::process::exit(1);
    }
    Ok(())
}

/// `runner swarm list`: daemon swarm sessions and pool usage.
async fn cmd_swarm_list(format: &str) -> Result<()> {
    use runner_cli::commands::swarm::{parse_list, render_list_json, render_list_text};

    let result = daemon_call("swarm_list", None).await?;
    let rows = parse_list(&result);
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => print!("{}", render_list_text(&rows)),
        "json" => println!("{}", render_list_json(&rows)),
        other => anyhow::bail!("unsupported swarm list format {other:?}: want text|json"),
    }
    Ok(())
}

/// `runner swarm kill`: terminate a session, reclaiming its slices.
async fn cmd_swarm_kill(swarm_id: &str) -> Result<()> {
    use runner_cli::commands::swarm::{parse_kill, render_kill_text};

    if swarm_id.trim().is_empty() {
        anyhow::bail!("swarm_id must not be empty");
    }
    let result = daemon_call(
        "swarm_kill",
        Some(serde_json::json!({ "swarm_id": swarm_id })),
    )
    .await?;
    print!("{}", render_kill_text(&parse_kill(&result)));
    Ok(())
}

/// `runner hook uninstall`: remove the managed hook, restore backup.
fn cmd_hook_uninstall() -> Result<()> {
    use runner_cli::hook::uninstall;

    let cwd = std::env::current_dir().context("cannot resolve working directory")?;
    match uninstall(&cwd).map_err(|e| anyhow::anyhow!(e))? {
        Some(restored) => println!("hook removed; restored {}", restored.display()),
        None => println!("hook removed"),
    }
    Ok(())
}

/// Fail-open tool cache: a bad path is logged and left unset so the
/// job still runs. `runner doctor` reports the same failure.
fn resolved_tool_cache(config: &RunnerConfig) -> Option<std::path::PathBuf> {
    match runner_sandbox::worker::resolve_tool_cache_dir(config.sandbox.tool_cache_dir.as_deref()) {
        Ok(path) => Some(path),
        Err(err) => {
            eprintln!("runner: tool cache unavailable ({err})");
            None
        }
    }
}

/// `runner exec --driver microvm`: route through the Tier-1 engine.
/// Kernel/rootfs come from the sandbox config; exits nonzero with a clean
/// message when KVM, images, or the Firecracker binary are unavailable.
async fn cmd_exec_microvm(
    config: &RunnerConfig,
    command: &[String],
    timeout: std::time::Duration,
    strict: bool,
) {
    use runner_sandbox::driver::{SandboxDriver, SandboxEngine};
    use runner_sandbox::microvm::MicroVmConfig;

    let (Some(kernel), Some(rootfs)) = (
        config.sandbox.kernel_path.clone(),
        config.sandbox.rootfs_path.clone(),
    ) else {
        eprintln!("runner exec failed: microvm tier needs sandbox.kernel_path and sandbox.rootfs_path in config");
        std::process::exit(1);
    };
    let tag = format!("exec-{}", std::process::id());
    let socket = std::env::temp_dir().join(format!("firecracker-{tag}.sock"));
    let vsock = std::env::temp_dir().join(format!("fc-vsock-{tag}.sock"));
    let bin = config
        .sandbox
        .firecracker_bin
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("firecracker"));
    let engine = SandboxEngine::new(SandboxDriver::MicroVm)
        .with_microvm(MicroVmConfig::new(socket, kernel, rootfs, vsock), bin)
        .with_microvm_snapshots(
            config.sandbox.microvm.snapshots,
            config.sandbox.microvm.snapshot_dir.clone(),
        )
        .with_strict(strict)
        .with_tool_cache(resolved_tool_cache(config));
    match engine.execute(command, timeout).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("runner exec failed: {e}");
            std::process::exit(1);
        }
    }
}

/// Container-only exec flags are rejected for every other driver.
/// `oci` is already normalized to `container` by the caller.
fn container_flags_for_driver(
    driver: &str,
    image: Option<&str>,
    no_network: bool,
    volumes: &[String],
    gpus: &[String],
    kvm: bool,
) -> Result<(), String> {
    if driver == "container" {
        return Ok(());
    }
    let extras = [
        image
            .is_some_and(|value| !value.trim().is_empty())
            .then_some("--image"),
        no_network.then_some("--no-network"),
        (!volumes.is_empty()).then_some("--volume"),
        (!gpus.is_empty()).then_some("--gpu"),
        kvm.then_some("--kvm"),
    ];
    let listed: Vec<&str> = extras.into_iter().flatten().collect();
    if listed.is_empty() {
        Ok(())
    } else {
        Err(format!("{} require --driver container", listed.join(", ")))
    }
}

/// Resolve `exec --selection-policy`/`--gpu-sku`/`--gpu-count`
/// into child GPU-visibility env: parse all flags fail-closed,
/// then share the provider device resolver (pure selection on
/// the sensed host; the daemon is not consulted).
fn exec_device_env(
    selection_policy: Option<String>,
    gpu_sku: Option<String>,
    gpu_count: Option<u32>,
) -> Result<Vec<(String, String)>, String> {
    use runner_core::mesh::peer::SelectionPolicy;
    let policy = selection_policy
        .map(|name| SelectionPolicy::parse(&name))
        .transpose()?;
    let sku = gpu_sku
        .map(|raw| {
            runner_core::governor::vram::normalize_gpu_sku(&raw)
                .ok_or_else(|| format!("unknown gpu sku: '{raw}'"))
        })
        .transpose()?;
    // Zero pins nothing successfully — reject before sensing.
    let count = gpu_count.unwrap_or(1);
    if count == 0 {
        return Err("gpu count must be at least 1".to_string());
    }
    runner_providers::providers::local::resolve_device_env_with_count(
        policy.unwrap_or_default(),
        sku.as_deref(),
        count,
    )
    .map_err(|e| format!("{e} for this exec"))
}

/// Container-tier arguments for [`cmd_exec_container`].
struct ContainerExecArgs {
    image: Option<String>,
    no_network: bool,
    volumes: Vec<String>,
    gpus: Vec<String>,
    kvm: bool,
    strict_devices: bool,
}

/// `runner exec --driver container`: route through the OCI engine.
/// Image resolves flag-over-config (fail closed when neither);
/// volumes parse up front (fail closed on malformed specs); the
/// probe fails closed before any spawn when no runtime resolves.
async fn cmd_exec_container(
    config: &RunnerConfig,
    command: &[String],
    timeout: std::time::Duration,
    args: ContainerExecArgs,
) {
    let ContainerExecArgs {
        image,
        no_network,
        volumes,
        gpus,
        kvm,
        strict_devices,
    } = args;
    use runner_sandbox::driver::{SandboxDriver, SandboxEngine};
    use runner_sandbox::oci::{parse_volume_spec, resolve_container_image, ContainerLaunch};

    let image = match resolve_container_image(image.as_deref(), &config.sandbox.container) {
        Ok(image) => image,
        Err(e) => {
            eprintln!("runner exec failed: {e}");
            std::process::exit(1);
        }
    };
    if gpus.iter().any(|spec| spec.trim().is_empty()) {
        eprintln!("runner exec failed: gpu spec must not be empty");
        std::process::exit(1);
    }
    let mut parsed_volumes = Vec::with_capacity(volumes.len());
    for spec in &volumes {
        match parse_volume_spec(spec) {
            Ok(volume) => parsed_volumes.push(volume),
            Err(e) => {
                eprintln!("runner exec failed: {e}");
                std::process::exit(1);
            }
        }
    }
    let no_network = no_network || config.sandbox.container.no_network;
    let network_profile =
        match runner_cli::agent::resolve_container_network_profile(config, no_network) {
            Ok(profile) => profile,
            Err(e) => {
                eprintln!("runner exec failed: {e}");
                std::process::exit(1);
            }
        };
    let launch = ContainerLaunch {
        runtime_override: config.sandbox.container.runtime_path.clone(),
        command: command.to_vec(),
        timeout,
        volumes: parsed_volumes,
        network_egress_filtering: config.security.network_egress_filtering,
        network_profile,
        image,
        no_network,
        env: None,
        auto_pull: config.sandbox.container.auto_pull,
        layer_cache_dir: config.sandbox.container.cache_dir.clone(),
        gc_policy: Some(runner_sandbox::oci::gc::GcPolicy::from_config(
            &config.storage.gc,
        )),
        gpus,
        kvm,
        kvm_path: None,
        strict_devices,
        cdi_dirs: config.sandbox.container.cdi_dirs.clone(),
    };
    let engine = SandboxEngine::new(SandboxDriver::Container)
        .with_container_launch(launch)
        .with_tool_cache(resolved_tool_cache(config));
    match engine.execute(command, timeout).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("runner exec failed: {e}");
            std::process::exit(1);
        }
    }
}

/// Resolve the dashboard bind address: `--listen` must be a
/// socket address (`IP:port`); `--port` overrides its port.
/// Anything else fails loudly — a console that silently binds
/// elsewhere would strand the browser launch.
fn resolve_dashboard_addr(listen: &str, port: Option<u16>) -> Result<std::net::SocketAddr> {
    let mut addr: std::net::SocketAddr = listen
        .parse()
        .map_err(|_| anyhow::anyhow!("--listen must be IP:port, got {listen:?}"))?;
    if let Some(port) = port {
        addr.set_port(port);
    }
    Ok(addr)
}

/// Plain HTTP control-plane and dashboard binds stay on loopback
/// unless the operator passes `--allow-insecure-remote`.
fn require_loopback_listen(
    addr: std::net::SocketAddr,
    allow_insecure_remote: bool,
) -> Result<std::net::SocketAddr> {
    if addr.ip().is_loopback() || allow_insecure_remote {
        return Ok(addr);
    }
    anyhow::bail!(
        "refusing non-loopback --listen {addr} on plain HTTP; pass --allow-insecure-remote to override"
    )
}

fn resolve_server_listen(
    listen: &str,
    allow_insecure_remote: bool,
) -> Result<std::net::SocketAddr> {
    let addr: std::net::SocketAddr = listen
        .parse()
        .map_err(|_| anyhow::anyhow!("--listen must be IP:port, got {listen:?}"))?;
    require_loopback_listen(addr, allow_insecure_remote)
}

/// Resolve the console bearer: explicit `--token` wins, then
/// `RUNNER_DASHBOARD_TOKEN` (keeps secrets out of world-readable
/// `/proc/<pid>/cmdline`), else a fresh per-run token. Blanks
/// fall through so surrounding whitespace can't strand
/// authorization with a mismatch.
fn resolve_console_token(flag: Option<String>, env: Option<String>, generated: String) -> String {
    for token in [flag, env].into_iter().flatten() {
        let trimmed = token.trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    generated
}

fn main() -> Result<()> {
    // Thin synchronous entrypoint: run the whole CLI on an explicit
    // 8 MiB thread (plus 8 MiB worker stacks) so the large dispatch
    // future never sits on Windows' 1 MiB OS main-thread stack.
    // Exit-code, error, and panic semantics match `#[tokio::main]`.
    let child = std::thread::Builder::new()
        .name("runner-main".to_string())
        .stack_size(CLI_STACK_BYTES)
        .spawn(|| {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(CLI_STACK_BYTES)
                .build()?;
            runtime.block_on(Box::pin(async_main()))
        })
        .map_err(|e| anyhow::anyhow!("runner: failed to spawn main thread: {e}"))?;
    match child.join() {
        Ok(res) => res,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

async fn async_main() -> Result<()> {
    // Load ~/.config/runner/env first so every subcommand sees configured
    // secrets without the user sourcing the file in shell.
    let _ = load_env_file();
    let cli = Cli::parse();
    let config = RunnerConfig::load_checked().map_err(anyhow::Error::msg)?;
    Box::pin(dispatch_command(cli, config)).await
}

async fn dispatch_command(cli: Cli, config: RunnerConfig) -> Result<()> {
    match cli.command {
        Commands::Init { org, repo, token } => {
            cmd_init(&config, org, repo, token)?;
        }
        Commands::Start {
            foreground,
            strict,
            selection_policy,
        } => {
            Box::pin(async {
            // CLI selection override wins over config; unknown names
            // fail the boot (fail closed, never a silent default).
            let mut config = config;
            if let Some(name) = selection_policy.as_deref() {
                match runner_core::mesh::peer::SelectionPolicy::parse(name) {
                    Ok(policy) => config.coordinator.selection_policy = policy,
                    Err(e) => {
                        eprintln!("runner start failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            if !foreground {
                return background::launch(None).await;
            }
            // Double-start prevention first: never hijack a live
            // daemon's socket and pidfile.
            match check_double_start(&resolve_pid_path()) {
                BootPidAction::AlreadyRunning(pid) => {
                    eprintln!(
                        "runner start failed: daemon already running with PID {pid}; \
                         refuse double-start"
                    );
                    std::process::exit(1);
                }
                BootPidAction::ReapStale(pid) => {
                    eprintln!("runner: removing stale pidfile for dead PID {pid}");
                    remove_pidfile(&resolve_pid_path());
                }
                BootPidAction::Proceed => {}
            }
            let pid_path = resolve_pid_path();
            let _daemon_lock = match DaemonLock::try_acquire(&lock_path_for(&pid_path)) {
                Ok(Some(lock)) => lock,
                Ok(None) => {
                    match read_pid(&pid_path) {
                        Ok(pid) => eprintln!(
                            "runner start failed: daemon already running with PID {pid}; \
                             refuse double-start"
                        ),
                        Err(_) => {
                            eprintln!("runner start failed: daemon lock is held")
                        }
                    }
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("runner start failed: daemon lock: {e}");
                    std::process::exit(1);
                }
            };
            let strict = runner_core::config::is_strict(strict, &config);
            if strict {
                if let Err(err) = runner_enterprise::ha::validate_ha_strict(&config.ha) {
                    eprintln!("runner start failed: {err}");
                    std::process::exit(1);
                }
            }
            // Fail-closed boot: a strict daemon refuses to supervise
            // workers it cannot sandbox.
            let tier2 = runner_sandbox::mounts::can_sandbox();
            if strict && !tier2 {
                eprintln!(
                    "runner start failed: sandbox unavailable: \
                     --strict refuses to supervise unsandboxed workers"
                );
                if let Some(mut log) = runner_enterprise::audit::AuditLog::open_default() {
                    log.append(
                        runner_enterprise::audit::LogLevel::Warn,
                        "sandbox",
                        "strict mode refused boot: host unconfined",
                    );
                }
                std::process::exit(1);
            }
            let detached = std::env::var_os("RUNNER_BACKGROUND_START").is_some();
            // Keep the system lock and PID for privileged installs, and
            // expose the same PID alongside the user's background log.
            let user_pid = if detached {
                Some(background::directory()?.join("runner.pid")).filter(|p| p != &pid_path)
            } else {
                None
            };
            write_current_pid(&pid_path).context("writing daemon PID")?;
            if let Some(path) = &user_pid {
                write_current_pid(path).context("writing user PID")?;
            }
            let state = new_shared_state();
            state.write().await.seed_from_config(&config);
            state.write().await.set_reservation_hooks(Arc::new(
                runner_enterprise::spend::EnterpriseReservationHooks::from_default_paths(
                    config.reservations.monthly_spend_cap_usd,
                    config.reservations.effective_rate(),
                ),
            ));
            let sock_path = resolve_sock_path();
            match IpcServer::bind(&sock_path, state.clone()).await {
                Ok(server) => {
                    eprintln!("runner: ipc listening on {}", server.path().display());
                    let server = Arc::new(server);
                    tokio::spawn(async move {
                        if let Err(e) = server.serve().await {
                            eprintln!("runner: ipc server exited: {e}");
                        }
                    });
                }
                Err(e) => {
                    if detached {
                        if let Some(path) = &user_pid { remove_pidfile(path); }
                        remove_pidfile(&pid_path);
                        return Err(e).context("IPC bind failed");
                    }
                    eprintln!("runner: ipc unavailable ({e}); continuing without socket");
                }
            }
            // LAN cache proxy: bind synchronously so dispatch knows
            // whether worker injection is safe; failure degrades to
            // upstream caching without affecting the daemon.
            {
                use runner_core::cache::server::{public_base_url, serve_on, CacheServerState};
                use runner_core::cache::store::CacheStore;
                let dir = runner_core::config::resolve_cache_dir(&config.cache);
                let max_bytes = config.cache.max_size_gb.saturating_mul(1024 * 1024 * 1024);
                match CacheStore::open(&dir, max_bytes) {
                    Ok(store) => match tokio::net::TcpListener::bind(&config.cache.listen).await {
                        Ok(listener) => {
                            let port = listener.local_addr().map(|a| a.port()).unwrap_or(8787);
                            let base = public_base_url(&config.cache.listen, port);
                            // Continuous peer registry: the resolver
                            // snapshots this table on every miss; the
                            // background browse starts below when LAN-bound.
                            let peer_table =
                                runner_core::mesh::discovery::MdnsCachePeerTable::new();
                            let mut server_state = CacheServerState::with_federation(
                                store,
                                base.clone(),
                                config.cache.federation.clone(),
                            );
                            server_state.peers = std::sync::Arc::new(
                                runner_core::cache::server::MdnsPeerResolver::with_table(
                                    peer_table.clone(),
                                ),
                            );
                            state.write().await.set_cache(server_state.clone());
                            eprintln!(
                                "runner: cache proxy on {} (advertised {base})",
                                config.cache.listen
                            );
                            // Background TTL sweep (creation-age eviction).
                            if server_state
                                .store
                                .spawn_ttl_sweeper(config.cache.ttl_secs, config.cache.sweep_secs)
                                .is_some()
                            {
                                eprintln!(
                                    "runner: cache TTL sweep every {}s (ttl {}s)",
                                    config.cache.sweep_secs.max(60),
                                    config.cache.ttl_secs
                                );
                            }
                            // LAN federation: advertise cache capability via
                            // mDNS when bound beyond loopback.
                            if runner_core::mesh::discovery::listen_is_lan(&config.cache.listen) {
                                match runner_core::mesh::discovery::primary_lan_ip() {
                                    Some(ip) => {
                                        let node_id =
                                            runner_core::mesh::discovery::generate_node_id();
                                        // Exclude our own advertisement from
                                        // peer snapshots, then start the
                                        // continuous background browse.
                                        peer_table.set_own_node_id(&node_id);
                                        peer_table.start_background_loop();
                                        let token = server_state.token.clone();
                                        let state = state.clone();
                                        tokio::spawn(async move {
                                            runner_core::mesh::discovery::LanDiscovery::advertise_loop(
                                                state, node_id, ip, port, token,
                                            )
                                            .await;
                                        });
                                    }
                                    None => eprintln!(
                                        "runner: no LAN address; skipping mDNS advertisement"
                                    ),
                                }
                            }
                            tokio::spawn(async move {
                                if let Err(e) = serve_on(listener, server_state).await {
                                    eprintln!("runner: cache proxy exited: {e}");
                                }
                            });
                        }
                        Err(e) => eprintln!(
                            "runner: cache proxy unavailable ({e}); workers use upstream caching"
                        ),
                    },
                    Err(e) => eprintln!(
                        "runner: cache store unavailable ({e}); workers use upstream caching"
                    ),
                }
            }
            if let Err(err) = config.governor.validate() {
                eprintln!("runner: {err}");
                std::process::exit(1);
            }
            if let Err(err) = config.sandbox.machines.validate() {
                eprintln!("runner: {err}");
                std::process::exit(1);
            }
            let slice = runner_core::governor::cgroup::CgroupSlice::system_default();
            if let Err(err) = slice.ensure_baseline_with_caps(&config.governor) {
                eprintln!("runner: cgroup caps unavailable ({err}). Poll-only mode works normally.");
            }
            if let Some(mut log) = runner_enterprise::audit::AuditLog::open_default() {
                log.append(
                    runner_enterprise::audit::LogLevel::Info,
                    "daemon",
                    &format!("daemon started (pid: {})", std::process::id()),
                );
            }
            // WAN federation identity (persisted once when generated;
            // untouched otherwise so daemon boots never rewrite config).
            let mut mesh_config = config.clone();
            let mut mesh_changed = false;
            if mesh_config.mesh.secret.is_none() {
                mesh_config.mesh.secret = Some(generate_secret_hex());
                mesh_changed = true;
            }
            let had_key = mesh_config.mesh.node_key.is_some();
            match runner_core::mesh::peer::ensure_node_keypair(&mut mesh_config) {
                Ok(_) => {
                    mesh_changed |= !had_key;
                }
                Err(e) => {
                    eprintln!("runner: mesh identity unavailable ({e}); WAN federation off");
                }
            }
            if mesh_changed {
                if let Err(e) = mesh_config.save() {
                    eprintln!("runner: failed to save mesh identity ({e}); WAN federation off");
                }
            }
            runner_cli::coordinator::spawn_peer_transport(&mesh_config, state.clone(), strict)
                .await;
            let ha = match runner_enterprise::ha::coordinator_from_config(&config) {
                Ok(ha) => ha,
                Err(err) => {
                    eprintln!("runner start failed: {err}");
                    std::process::exit(1);
                }
            };
            if ha.enabled() && ha.configured_role() == "active" {
                let _ = ha.acquire_or_renew(
                    &ha.node_id(),
                    runner_enterprise::ha::unix_ms(),
                    ha.ttl_ms(),
                );
            }
            let dispatch = if ha.enabled() {
                match ha.require_active(runner_enterprise::ha::unix_ms()) {
                    Ok(()) => true,
                    Err(reject) => {
                        eprintln!("runner: ha fence refuses CI dispatch: {}", reject.message());
                        false
                    }
                }
            } else {
                true
            };
            let ha_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(dispatch));
            if ha.enabled() {
                runner_enterprise::ha::spawn_ha_loop(
                    ha,
                    std::sync::Arc::new(
                        runner_enterprise::control_plane::fleet::FleetRegistry::new(),
                    ),
                    config.ha.standby_url.clone(),
                    runner_core::config::ha_replication_token(&config.ha),
                    config.security.air_gapped,
                    Some(std::sync::Arc::clone(&ha_gate)),
                );
            }
            if !dispatch {
                eprintln!("runner: passive ha node; CI dispatch stays fenced until this node holds the lease");
            }
            spawn_coordinator_with_gate(&config, state.clone(), strict, Some(ha_gate)).await;
            spawn_embedded_listener(&config, state.clone()).await;
            let power_watcher = runner_core::power::start();
            spawn_power_audit_task(power_watcher.as_ref().map(|w| w.subscribe()));
            let result = run_supervisor(state, power_watcher.as_ref().map(|w| w.subscribe())).await;
            if let Some(path) = &user_pid { remove_pidfile(path); }
            remove_pidfile(&pid_path);
            result?;
            Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Stop { force, .. } => {
            cmd_stop(force)?;
        }
        Commands::Status { format } => {
            Box::pin(async {
            let mut report = status_report();
            let method = if format == "json" { "status" } else { "snapshot" };
            let socket = resolve_sock_path();
            let result = if cfg!(unix) && !socket.try_exists()? {
                Err(std::io::ErrorKind::NotFound.into())
            } else {
                ipc_call(&socket, method).await
            };
            let response = match result {
                Ok(resp) if resp.get("result").is_some() => resp,
                Ok(_) => anyhow::bail!("invalid daemon status response"),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused) => {
                    report.status = "stopped";
                    if format == "json" {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        println!("runner stopped");
                    }
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            };
            if format == "json" {
                println!("{}", serde_json::to_string_pretty(&response["result"])?);
            } else {
                let temp = report
                    .host
                    .temperature_c
                    .map(|t| format!("{t:.1}°C"))
                    .unwrap_or_else(|| "n/a".to_string());
                let power = if report.host.discharging {
                    "battery"
                } else {
                    "AC"
                };
                let afk_boost = response["result"]["afk_boosted"].as_bool().unwrap_or(false);
                let afk_mode = response["result"]["afk_mode"].as_str().unwrap_or("auto").to_string();
                let afk = if afk_boost {
                    format!("BOOSTED ({afk_mode})")
                } else {
                    afk_mode
                };
                println!(
                    "runner {} | cores {}/{} | mem {}MB avail | cpu PSI {:.2}% ({:?}) | slots {} | weight {:?} | temp {} | power {} | afk {}",
                    report.status,
                    report.host.total_cores,
                    report.host.physical_cores,
                    report.host.available_memory_bytes / 1024 / 1024,
                    report.host.psi_pressure.cpu_some_avg10,
                    report.host.psi_pressure.cpu_level,
                    report.concurrency.max_slots,
                    report.host.cgroup_weight,
                    temp,
                    power,
                    afk,
                );
                // Own-hardware license slots (offline, from the local
                // config; the coordinator counts this host + 4 peers).
                let mesh_peers = RunnerConfig::load_checked()
                    .map(|loaded| loaded.peers)
                    .unwrap_or_default();
                let used =
                    runner_core::mesh::peer::own_hardware_slots(&mesh_peers).len();
                match runner_enterprise::license::license_max_nodes() {
                    Some(limit) => println!(
                        "own_hardware_slots: {used}/{}",
                        limit.saturating_add(1)
                    ),
                    None => println!("own_hardware_slots: {used}/unlimited"),
                }
            }
            Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Mcp { transport, command } => {
            Box::pin(async {
                if let Some(McpCommands::Install { target }) = command {
                    cmd_mcp_install(&target)?;
                    return Ok(());
                }
                if transport != "stdio" {
                    anyhow::bail!("unsupported mcp transport {transport:?}: only \"stdio\"");
                }
                let state = new_shared_state();
                state.write().await.seed_from_config(&config);
                let agent = Arc::new(runner_cli::agent::CliAgentTools::new(config.clone()));
                let server = McpServer::new(ToolContext::new(state, config).with_agent(agent));
                server.serve_stdio().await?;
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Server {
            listen,
            oidc_issuer,
            client_id,
            client_secret,
            token,
            allow_insecure_remote,
        } => {
            Box::pin(async {
                use runner_enterprise::control_plane::auth::{
                    random_hex, OidcConfig, OidcManager, SessionStore,
                };
                use runner_enterprise::control_plane::fleet::FleetRegistry;
                use runner_enterprise::control_plane::server::{serve_on, AppState};
                let entitlements = snapshot_entitlements();
                let oidc = match (oidc_issuer, client_id, client_secret) {
                    (Some(issuer), Some(id), Some(secret)) => {
                        if !entitlements.sso {
                            eprintln!(
                                "runner: OIDC SSO configured but not licensed \
                                 (community covers local + mesh); login endpoints will 403"
                            );
                        }
                        eprintln!("runner: OIDC SSO enabled (issuer {issuer})");
                        Some(OidcManager::new(OidcConfig {
                            issuer_url: issuer.clone(),
                            client_id: id,
                            client_secret: secret,
                            redirect_uri: format!("http://{listen}/auth/callback"),
                        }))
                    }
                    (None, None, None) => {
                        eprintln!("runner: OIDC disabled; fleet API only");
                        None
                    }
                    _ => anyhow::bail!(
                        "OIDC needs all of --oidc-issuer, --client-id, --client-secret"
                    ),
                };
                if runner_core::config::is_strict(false, &config) {
                    runner_enterprise::ha::validate_ha_strict(&config.ha)
                        .map_err(anyhow::Error::msg)?;
                }
                let token = resolve_console_token(
                    token,
                    std::env::var("RUNNER_DASHBOARD_TOKEN").ok(),
                    random_hex(16),
                );
                let ha_token = if config.ha.enabled {
                    runner_core::config::ha_replication_token(&config.ha)
                } else {
                    None
                };
                let state = AppState::new(
                    FleetRegistry::new()
                        .with_max_nodes(runner_enterprise::license::license_max_nodes())
                        .with_token_secret(runner_core::config::ha_fleet_token_secret(&config.ha)),
                    SessionStore::new(std::time::Duration::from_secs(3600)),
                    oidc,
                    Some(token.clone()),
                    config.sandbox.container.cache_dir.clone(),
                    None,
                )
                .with_prometheus(config.telemetry.prometheus_enabled)
                .with_entitlements(entitlements)
                .with_ha_token(ha_token)
                .with_ha(
                    runner_enterprise::ha::coordinator_from_config(&config)
                        .map_err(anyhow::Error::msg)?,
                )
                .with_chargeback(
                    runner_enterprise::policy::default_policy_path(),
                    runner_enterprise::spend::default_chargeback_path(),
                );
                if state.ha.enabled() {
                    if entitlements.ha {
                        runner_enterprise::ha::spawn_ha_loop(
                            state.ha.clone(),
                            state.fleet.clone(),
                            config.ha.standby_url.clone(),
                            runner_core::config::ha_replication_token(&config.ha),
                            config.security.air_gapped,
                            None,
                        );
                    } else {
                        eprintln!(
                            "runner: HA configured but not licensed \
                             (community covers local + mesh); running solo"
                        );
                    }
                }
                let addr = resolve_server_listen(&listen, allow_insecure_remote)?;
                let listener = tokio::net::TcpListener::bind(addr).await?;
                eprintln!("runner: control plane listening on {addr}");
                eprintln!("runner: fleet API bearer token: {token}");
                serve_on(listener, state).await?;
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Dashboard {
            listen,
            port,
            foreground,
            no_open,
            token,
            allow_insecure_remote,
        } => {
            Box::pin(async {
                use runner_cli::commands::auth::open_browser;
                use runner_enterprise::control_plane::auth::{random_hex, SessionStore};
                use runner_enterprise::control_plane::fleet::FleetRegistry;
                use runner_enterprise::control_plane::server::{serve_on, AppState};
                let addr = require_loopback_listen(
                    resolve_dashboard_addr(&listen, port)?,
                    allow_insecure_remote,
                )?;
                // Single-user local console: no OIDC. The bearer is
                // caller-supplied or fresh per run (never empty).
                let token = resolve_console_token(
                    token,
                    std::env::var("RUNNER_DASHBOARD_TOKEN").ok(),
                    random_hex(16),
                );
                if !foreground {
                    return background::launch(Some(background::Dashboard {
                        token: &token,
                        no_open,
                        addr,
                    }))
                    .await;
                }
                if runner_core::config::is_strict(false, &config) {
                    runner_enterprise::ha::validate_ha_strict(&config.ha)
                        .map_err(anyhow::Error::msg)?;
                }
                let entitlements = snapshot_entitlements();
                let ha_token = if config.ha.enabled {
                    runner_core::config::ha_replication_token(&config.ha)
                } else {
                    None
                };
                let state = AppState::new(
                    FleetRegistry::new()
                        .with_max_nodes(runner_enterprise::license::license_max_nodes())
                        .with_token_secret(runner_core::config::ha_fleet_token_secret(&config.ha)),
                    SessionStore::new(std::time::Duration::from_secs(3600)),
                    None,
                    Some(token.clone()),
                    config.sandbox.container.cache_dir.clone(),
                    None,
                )
                .with_prometheus(config.telemetry.prometheus_enabled)
                .with_entitlements(entitlements)
                .with_ha_token(ha_token)
                .with_ha(
                    runner_enterprise::ha::coordinator_from_config(&config)
                        .map_err(anyhow::Error::msg)?,
                )
                .with_chargeback(
                    runner_enterprise::policy::default_policy_path(),
                    runner_enterprise::spend::default_chargeback_path(),
                );
                if state.ha.enabled() {
                    if entitlements.ha {
                        runner_enterprise::ha::spawn_ha_loop(
                            state.ha.clone(),
                            state.fleet.clone(),
                            config.ha.standby_url.clone(),
                            runner_core::config::ha_replication_token(&config.ha),
                            config.security.air_gapped,
                            None,
                        );
                    } else {
                        eprintln!(
                            "runner: HA configured but not licensed \
                             (community covers local + mesh); running solo"
                        );
                    }
                }
                let listener = tokio::net::TcpListener::bind(&addr).await?;
                // Advertise the bound address (not the requested one),
                // so `--port 0` opens the OS-assigned port.
                let bound = listener.local_addr()?;
                let url = background::dashboard_url(bound, &token);
                let mut dashboard_lock = None;
                if std::env::var_os("RUNNER_BACKGROUND_DASHBOARD").is_some() {
                    let dir = background::directory()?;
                    dashboard_lock = Some(
                        DaemonLock::try_acquire(&dir.join("dashboard.lock"))?
                            .context("dashboard already running")?,
                    );
                    write_current_pid(&dir.join("dashboard.pid"))?;
                    println!("{bound}");
                } else {
                    eprintln!("runner: dashboard listening at {url}");
                }
                if !no_open {
                    // Detached: browser exit waits must never delay
                    // serving (dropping the handle keeps it running).
                    tokio::task::spawn_blocking(move || {
                        if open_browser(&url).is_err() {
                            eprintln!("runner: could not open a browser. Use the printed link.");
                        }
                    });
                }
                serve_on(listener, state).await?;
                drop(dashboard_lock);
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Mesh { command } => {
            Box::pin(async {
                match command {
                    MeshCommands::Invite {
                        role,
                        max_cores,
                        max_ram,
                        ttl,
                        name,
                    } => {
                        cmd_mesh_invite(&role, max_cores, &max_ram, &ttl, &name)?;
                    }
                    MeshCommands::List { format, lan } => {
                        cmd_mesh_list(&format, lan).await?;
                    }
                    MeshCommands::Revoke { node_id } => {
                        cmd_mesh_revoke(&node_id).await?;
                    }
                };
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Join {
            token,
            coordinator,
            coordinator_pubkey,
            attach_host,
            origin,
        } => {
            let origin = runner_core::mesh::proto::NodeOrigin::parse(&origin)
                .map_err(|e| anyhow::anyhow!(e))?;
            Box::pin(cmd_join(
                &token,
                &coordinator,
                &coordinator_pubkey,
                attach_host,
                origin,
            ))
            .await?;
        }
        Commands::Service { command } => match command {
            ServiceCommands::Install => runner_cli::service::install()?,
            ServiceCommands::Status => runner_cli::service::status()?,
            ServiceCommands::Stop => runner_cli::service::stop()?,
            ServiceCommands::Start => runner_cli::service::start()?,
            ServiceCommands::Uninstall => runner_cli::service::uninstall()?,
        },
        Commands::Auth { command } => {
            Box::pin(async {
                match command {
                    AuthCommands::Github { token } => cmd_auth_github(token)?,
                    AuthCommands::Gitlab { token } => cmd_auth_gitlab(token)?,
                    AuthCommands::Bitbucket {
                        client_id,
                        client_secret,
                    } => cmd_auth_bitbucket(client_id, client_secret)?,
                    AuthCommands::Status => cmd_auth_status()?,
                    AuthCommands::Login {
                        forge,
                        url,
                        no_browser,
                    } => {
                        cmd_auth_login(&config, &forge, url.as_deref(), no_browser).await?;
                    }
                    AuthCommands::Logout { forge } => cmd_auth_logout(forge.as_deref())?,
                    AuthCommands::GitCredential { operation } => {
                        cmd_auth_git_credential(&operation)?
                    }
                };
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Audit { command } => match command {
            AuditCommands::Verify { file } => cmd_audit_verify(file)?,
            AuditCommands::Export { file, format, out } => cmd_audit_export(file, &format, out)?,
            AuditCommands::Attest {
                name,
                digest,
                tier,
                rootfs_digest,
                egress_driver,
                enforced,
                air_gapped,
                rules,
                actor,
                issuer,
                out,
                audit_log,
            } => {
                use runner_enterprise::provenance::{
                    EgressClaim, Provenance, SandboxClaim, SandboxTier, Subject,
                };
                let provenance = Provenance {
                    subjects: vec![Subject {
                        name,
                        sha256: digest,
                    }],
                    sandbox: SandboxClaim {
                        tier: SandboxTier::parse(&tier).map_err(|err| anyhow::anyhow!(err))?,
                        rootfs_or_image_digest: rootfs_digest,
                    },
                    egress: EgressClaim {
                        driver: egress_driver,
                        enforced,
                        air_gapped,
                        rules_installed: rules,
                    },
                    actor,
                    issuer,
                };
                cmd_audit_attest(provenance, &out, audit_log)?
            }
            AuditCommands::VerifyStatement { file } => cmd_audit_verify_statement(&file)?,
        },
        Commands::License { command } => match command {
            LicenseCommands::Activate { key } => cmd_license_activate(key)?,
            LicenseCommands::Status { format } => cmd_license_status(&format)?,
            LicenseCommands::Clear => cmd_license_clear()?,
        },
        Commands::Bench {
            iterations,
            warmup,
            soak_secs,
            suite,
            format,
            out,
            save,
            compare,
            max_regression_pct,
        } => {
            Box::pin(cmd_bench(
                iterations,
                warmup,
                soak_secs,
                &suite,
                &format,
                out,
                save,
                compare,
                max_regression_pct,
            ))
            .await?
        }
        Commands::Policy { command } => match command {
            PolicyCommands::Inspect => cmd_policy_inspect(&config)?,
            PolicyCommands::Chargeback {
                tenant,
                format,
                month,
                policy,
                ledger,
            } => cmd_policy_chargeback(tenant, &format, month, policy, ledger)?,
        },
        Commands::Top { interval_ms, once } => {
            Box::pin(runner_cli::top::run(
                &resolve_sock_path(),
                interval_ms,
                once,
            ))
            .await?;
        }
        Commands::Listen { port, secret } => {
            Box::pin(cmd_listen(port, secret)).await?;
        }
        Commands::Throttle { level, duration } => {
            Box::pin(cmd_throttle(&level, duration)).await?;
        }
        Commands::Doctor {
            enterprise,
            egress,
            format,
            strict,
            storage_json,
        } => {
            Box::pin(cmd_doctor(
                &config,
                enterprise,
                egress,
                &format,
                strict,
                storage_json,
            ))
            .await?;
        }
        Commands::MemoryProbe { format } => {
            Box::pin(cmd_memory_probe(&format)).await?;
        }
        Commands::Provider { command } => {
            Box::pin(async {
                match command {
                    ProviderCommands::Test { provider } => {
                        cmd_provider_test(&provider, &config).await?;
                    }
                };
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Hook { command } => match command {
            HookCommands::Install { cmd } => {
                cmd_hook_install(cmd.as_deref())?;
            }
            HookCommands::Uninstall => {
                cmd_hook_uninstall()?;
            }
        },
        Commands::Cloud { command } => {
            Box::pin(async {
                match command {
                    CloudCommands::List { format } => {
                        cmd_cloud_list(&format).await?;
                    }
                    CloudCommands::Terminate { instance_id } => {
                        cmd_cloud_terminate(&instance_id).await?;
                    }
                    CloudCommands::Purge => {
                        cmd_cloud_purge().await?;
                    }
                };
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Cache { command } => {
            Box::pin(async {
                match command {
                    CacheCommands::Stats { format } => {
                        cmd_cache_stats(&format).await?;
                    }
                    CacheCommands::Clear { all, older_than } => {
                        cmd_cache_clear(all, older_than).await?;
                    }
                    CacheCommands::Peers { format } => {
                        cmd_cache_peers(&format).await?;
                    }
                };
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Swarm { command } => {
            Box::pin(async {
                match command {
                    SwarmCommands::List { format } => {
                        cmd_swarm_list(&format).await?;
                    }
                    SwarmCommands::Kill { swarm_id } => {
                        cmd_swarm_kill(&swarm_id).await?;
                    }
                };
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Image { command } => {
            Box::pin(async {
                match command {
                    ImageCommands::Pull { image } => {
                        cmd_image_pull(&config, &image).await?;
                    }
                    ImageCommands::List { format } => {
                        cmd_image_list(&config, &format)?;
                    }
                    ImageCommands::Prune { dry_run } => {
                        cmd_image_prune(&config, dry_run)?;
                    }
                    ImageCommands::Rm { image, force } => {
                        cmd_image_rm(&config, &image, force)?;
                    }
                };
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Snapshot { command } => match command {
            SnapshotCommands::Create { name } => {
                cmd_snapshot_create(&name)?;
            }
            SnapshotCommands::Restore { name, force } => {
                cmd_snapshot_restore(&name, force)?;
            }
            SnapshotCommands::List { format } => {
                cmd_snapshot_list(&format)?;
            }
            SnapshotCommands::Rm { name } => {
                cmd_snapshot_rm(&name)?;
            }
        },
        Commands::Machine { command } => {
            Box::pin(async {
                match command {
                    MachineCommands::Create {
                        name,
                        backend,
                        profile,
                        agent,
                        root,
                        gpu_count,
                        gpu_sku,
                        vcpus,
                        mem_mib,
                        services,
                    } => {
                        cmd_machine_create(
                            &config,
                            &name,
                            &backend,
                            &profile,
                            agent.as_deref(),
                            &root,
                            gpu_count,
                            gpu_sku.as_deref(),
                            vcpus,
                            mem_mib,
                            services,
                        )?;
                    }
                    MachineCommands::Fork { parent, fork_name } => {
                        cmd_machine_fork(&config, &parent, &fork_name).await?;
                    }
                    MachineCommands::Exec {
                        name,
                        cwd,
                        timeout_secs,
                        command,
                    } => {
                        cmd_machine_exec(&config, &name, cwd.as_deref(), timeout_secs, &command)
                            .await?;
                    }
                    MachineCommands::Start { name } => {
                        cmd_machine_control(&config, &name, "start").await?;
                    }
                    MachineCommands::Pause { name } => {
                        cmd_machine_control(&config, &name, "pause").await?;
                    }
                    MachineCommands::Resume { name } => {
                        cmd_machine_control(&config, &name, "resume").await?;
                    }
                    MachineCommands::Stop { name } => {
                        cmd_machine_control(&config, &name, "stop").await?;
                    }
                    MachineCommands::Rm { name } => {
                        cmd_machine_control(&config, &name, "rm").await?;
                    }
                    MachineCommands::Port {
                        name,
                        local_port,
                        guest_port,
                        bind,
                    } => {
                        cmd_machine_port(&config, &name, local_port, guest_port, &bind).await?;
                    }
                    MachineCommands::Attach {
                        name,
                        endpoints,
                        shell,
                        mux,
                        pane,
                        read_only,
                        takeover,
                    } => {
                        cmd_machine_attach(
                            &config,
                            &name,
                            endpoints,
                            shell.as_deref(),
                            AttachMuxOpts {
                                mux,
                                pane,
                                read_only,
                                takeover,
                            },
                        )
                        .await?;
                    }
                    MachineCommands::Ls { format } => {
                        cmd_machine_ls(&config, &format)?;
                    }
                    MachineCommands::Inspect { name, format } => {
                        cmd_machine_inspect(&config, &name, &format)?;
                    }
                }
                Ok::<(), anyhow::Error>(())
            })
            .await?;
        }
        Commands::Exec {
            command,
            no_sandbox,
            timeout_mins,
            driver,
            strict,
            image,
            no_network,
            volume,
            gpu,
            kvm,
            selection_policy,
            gpu_sku,
            gpu_count,
        } => {
            Box::pin(async {
            let timeout = std::time::Duration::from_secs(timeout_mins.max(1) * 60);
            let strict = runner_core::config::is_strict(strict, &config);
            let tier = match runner_sandbox::driver::SandboxDriver::from_name(&driver) {
                Ok(tier) => tier,
                Err(e) => {
                    eprintln!("runner exec failed: {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = container_flags_for_driver(
                tier.name(),
                image.as_deref(),
                no_network,
                &volume,
                &gpu,
                kvm,
            ) {
                eprintln!("runner exec failed: {e}");
                std::process::exit(1);
            }
            // Device selection is process-tier only: the container
            // tier maps GPUs through --gpu CDI requests and the
            // microvm tier has no GPU passthrough. Fail closed
            // rather than silently ignoring the flags.
            let wants_device_pick =
                selection_policy.is_some() || gpu_sku.is_some() || gpu_count.is_some();
            if wants_device_pick && tier != runner_sandbox::driver::SandboxDriver::Process {
                eprintln!(
                    "runner exec failed: --selection-policy/--gpu-sku/--gpu-count require the process tier"
                );
                std::process::exit(1);
            }
            let device_env = if wants_device_pick {
                match exec_device_env(selection_policy, gpu_sku, gpu_count) {
                    Ok(env) => env,
                    Err(e) => {
                        eprintln!("runner exec failed: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                Vec::new()
            };
            if tier == runner_sandbox::driver::SandboxDriver::MicroVm {
                cmd_exec_microvm(&config, &command, timeout, strict).await;
                return Ok::<(), anyhow::Error>(());
            }
            if tier == runner_sandbox::driver::SandboxDriver::Container {
                cmd_exec_container(
                    &config,
                    &command,
                    timeout,
                    ContainerExecArgs {
                        image,
                        no_network,
                        volumes: volume,
                        gpus: gpu,
                        kvm,
                        strict_devices: strict,
                    },
                )
                .await;
                return Ok::<(), anyhow::Error>(());
            }
            match runner_providers::providers::local::execute_local_sandboxed_with_env(
                &command,
                &device_env,
                no_sandbox,
                timeout,
                strict,
            )
            .await
            {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("runner exec failed: {e:#}");
                    std::process::exit(1);
                }
            }
            })
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_main_thread_stack_is_eight_mib() {
        assert_eq!(CLI_STACK_BYTES, 8 * 1024 * 1024);
    }

    #[test]
    fn mode_banner_names_profile_tier_and_cap() {
        use runner_core::config::ProfileMode;
        use runner_enterprise::license::{community_fallback, LicenseStatus, LicenseTier};
        let banner = render_mode_banner(ProfileMode::Local, &community_fallback());
        assert!(banner.contains("mode: community (local)"), "{banner}");
        assert!(banner.contains("license: community"), "{banner}");
        assert!(banner.contains("4 remote peers"), "{banner}");
        let team = LicenseStatus {
            verified: true,
            tier: LicenseTier::Team,
            source: "file".to_string(),
            customer: Some("acme".to_string()),
            features: vec!["policy".to_string()],
            max_nodes: Some(20),
            expires_at: None,
            note: String::new(),
            pubkey_override: false,
        };
        let banner = render_mode_banner(ProfileMode::Enterprise, &team);
        assert!(banner.contains("mode: enterprise"), "{banner}");
        assert!(banner.contains("license: team acme"), "{banner}");
        assert!(banner.contains("20 remote peers"), "{banner}");
    }

    #[test]
    fn join_and_revoke_flags_parse() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "runner",
            "join",
            "tok",
            "--coordinator",
            "c:1",
            "--coordinator-pubkey",
            "pk",
        ])
        .unwrap();
        match cli.command {
            Commands::Join {
                attach_host,
                origin,
                ..
            } => {
                assert_eq!(attach_host, None);
                assert_eq!(origin, "own-hardware");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "runner",
            "join",
            "tok",
            "--coordinator",
            "c:1",
            "--coordinator-pubkey",
            "pk",
            "--attach-host",
            "host-h",
            "--origin",
            "managed-cloud",
        ])
        .unwrap();
        match cli.command {
            Commands::Join {
                attach_host,
                origin,
                ..
            } => {
                assert_eq!(attach_host.as_deref(), Some("host-h"));
                assert_eq!(origin, "managed-cloud");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from(["runner", "mesh", "revoke", "peer-old"]).unwrap();
        match cli.command {
            Commands::Mesh {
                command: MeshCommands::Revoke { node_id },
            } => {
                assert_eq!(node_id, "peer-old");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn dispatch_future_stays_far_below_windows_main_stack() {
        // Every heavy arm is heap-boxed, so the dispatcher future itself
        // must stay tiny; a future subcommand added without boxing trips
        // this bound instead of overflowing Windows' 1 MiB main thread.
        let cli = Cli {
            command: Commands::Status {
                format: String::new(),
            },
        };
        let future = dispatch_command(cli, RunnerConfig::default());
        let size = std::mem::size_of_val(&future);
        assert!(
            size <= 64 * 1024,
            "dispatch future too large for the 1 MiB Windows main thread: {size} bytes"
        );
    }

    #[test]
    fn container_flags_are_rejected_off_the_container_driver() {
        assert!(container_flags_for_driver(
            "container",
            Some("img"),
            true,
            &["a:b".into()],
            &["all".into()],
            true
        )
        .is_ok());
        assert!(container_flags_for_driver("process", None, false, &[], &[], false).is_ok());
        let err = container_flags_for_driver(
            "process",
            Some("ubuntu"),
            true,
            &["/data:/data".into()],
            &["0".into()],
            true,
        )
        .unwrap_err();
        assert!(err.contains("--image"), "{err}");
        assert!(err.contains("--no-network"), "{err}");
        assert!(err.contains("--volume"), "{err}");
        assert!(err.contains("--gpu"), "{err}");
        assert!(err.contains("--kvm"), "{err}");
        assert!(err.contains("container"), "{err}");
        let micro = container_flags_for_driver("microvm", None, false, &[], &["all".into()], false)
            .unwrap_err();
        assert!(micro.contains("--gpu"), "{micro}");
    }

    // Alive PID refuses boot; dead PID reaps; absent or torn files
    // proceed (the write later in boot heals them).
    #[test]
    fn double_start_verdicts() {
        let dir = runner_core::test_support::TempDir::new("boot-pid").unwrap();
        let live = dir.path().join("live.pid");
        std::fs::write(&live, std::process::id().to_string()).unwrap();
        assert!(matches!(
            check_double_start(&live),
            BootPidAction::AlreadyRunning(_)
        ));
        let stale = dir.path().join("stale.pid");
        std::fs::write(&stale, (u32::MAX - 100).to_string()).unwrap();
        assert!(matches!(
            check_double_start(&stale),
            BootPidAction::ReapStale(_)
        ));
        assert!(matches!(
            check_double_start(&dir.path().join("absent.pid")),
            BootPidAction::Proceed
        ));
        let torn = dir.path().join("torn.pid");
        std::fs::write(&torn, "not-a-pid").unwrap();
        assert!(matches!(check_double_start(&torn), BootPidAction::Proceed));
    }

    #[test]
    fn stop_cleanup_keeps_files_while_the_daemon_lock_is_held() {
        let dir = runner_core::test_support::TempDir::new("stop-lock").unwrap();
        let pid_path = dir.path().join("runner.pid");
        let sock_path = dir.path().join("runner.sock");
        std::fs::write(&pid_path, b"1").unwrap();
        std::fs::write(&sock_path, b"sock").unwrap();
        let held = DaemonLock::try_acquire(&lock_path_for(&pid_path))
            .unwrap()
            .expect("hold the lock");
        assert!(!cleanup_pid_and_sock_after_lock(&pid_path, &sock_path).unwrap());
        assert_eq!(std::fs::read(&pid_path).unwrap(), b"1");
        assert_eq!(std::fs::read(&sock_path).unwrap(), b"sock");
        drop(held);
        assert!(cleanup_pid_and_sock_after_lock(&pid_path, &sock_path).unwrap());
        assert!(!pid_path.exists());
        assert!(!sock_path.exists());
    }

    #[test]
    fn root_version_flags_print_runner_version() {
        for flag in ["--version", "-V"] {
            let err = Cli::command()
                .try_get_matches_from(["runner", flag])
                .unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
            let rendered = err.render().to_string();
            assert!(
                rendered.contains(&format!("runner {}", env!("CARGO_PKG_VERSION"))),
                "unexpected version output: {rendered}"
            );
        }
    }

    #[test]
    fn auth_login_logout_parse() {
        use clap::Parser;
        // Explicit forge plus headless flag.
        let cli =
            Cli::try_parse_from(["runner", "auth", "login", "github", "--no-browser"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Auth {
                command: AuthCommands::Login {
                    no_browser: true,
                    url: None,
                    ..
                }
            }
        ));
        // Forge defaults to github.
        let cli = Cli::try_parse_from(["runner", "auth", "login"]).unwrap();
        match cli.command {
            Commands::Auth {
                command:
                    AuthCommands::Login {
                        forge, no_browser, ..
                    },
            } => {
                assert_eq!(forge, "github");
                assert!(!no_browser);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        // Self-hosted gitlab URL flag.
        let cli = Cli::try_parse_from([
            "runner",
            "auth",
            "login",
            "gitlab",
            "--url",
            "https://git.example.com/",
        ])
        .unwrap();
        match cli.command {
            Commands::Auth {
                command: AuthCommands::Login { forge, url, .. },
            } => {
                assert_eq!(forge, "gitlab");
                assert_eq!(url.as_deref(), Some("https://git.example.com/"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        // Logout with and without a target.
        let cli = Cli::try_parse_from(["runner", "auth", "logout"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Auth {
                command: AuthCommands::Logout { forge: None }
            }
        ));
        let cli = Cli::try_parse_from(["runner", "auth", "logout", "gitlab"]).unwrap();
        match cli.command {
            Commands::Auth {
                command: AuthCommands::Logout { forge },
            } => assert_eq!(forge.as_deref(), Some("gitlab")),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn auth_git_credential_parse() {
        use clap::Parser;
        // The operation is a free string (unknown future operations
        // must parse so the helper can silently ignore them).
        for op in ["get", "store", "erase", "capability"] {
            let cli = Cli::try_parse_from(["runner", "auth", "git-credential", op]).unwrap();
            assert!(matches!(
                cli.command,
                Commands::Auth {
                    command: AuthCommands::GitCredential { .. }
                }
            ));
        }
        let cli = Cli::try_parse_from(["runner", "auth", "git-credential", "get"]).unwrap();
        match cli.command {
            Commands::Auth {
                command: AuthCommands::GitCredential { operation },
            } => assert_eq!(operation, "get"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn selection_flags_parse_on_start_and_exec() {
        use clap::Parser;
        let cli =
            Cli::try_parse_from(["runner", "start", "--selection-policy", "max-headroom"]).unwrap();
        match cli.command {
            Commands::Start {
                selection_policy, ..
            } => assert_eq!(selection_policy.as_deref(), Some("max-headroom")),
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from(["runner", "start"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Start {
                selection_policy: None,
                ..
            }
        ));
        let cli = Cli::try_parse_from([
            "runner",
            "exec",
            "--selection-policy",
            "local-first",
            "--gpu-sku",
            "h100",
            "--gpu-count",
            "2",
            "--",
            "nvidia-smi",
        ])
        .unwrap();
        match cli.command {
            Commands::Exec {
                selection_policy,
                gpu_sku,
                gpu_count,
                command,
                ..
            } => {
                assert_eq!(selection_policy.as_deref(), Some("local-first"));
                assert_eq!(gpu_sku.as_deref(), Some("h100"));
                assert_eq!(gpu_count, Some(2));
                assert_eq!(command, vec!["nvidia-smi".to_string()]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn exec_device_env_rejects_bad_flags_before_sensing() {
        // Unknown policy and SKU names fail without touching
        // hardware (parse errors precede the NVML/sysfs probe).
        let err = exec_device_env(Some("round-robin".to_string()), None, None).unwrap_err();
        assert!(err.contains("unknown selection policy"), "{err}");
        let err = exec_device_env(None, Some("tpu-v4".to_string()), None).unwrap_err();
        assert!(err.contains("unknown gpu sku"), "{err}");
        // Zero count fails before sensing too.
        let err = exec_device_env(None, None, Some(0)).unwrap_err();
        assert!(err.contains("at least 1"), "{err}");
    }

    #[test]
    fn snapshot_group_parse() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["runner", "snapshot", "create", "v1"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Snapshot {
                command: SnapshotCommands::Create { .. }
            }
        ));
        let cli = Cli::try_parse_from(["runner", "snapshot", "restore", "v1", "--force"]).unwrap();
        match cli.command {
            Commands::Snapshot {
                command: SnapshotCommands::Restore { name, force },
            } => {
                assert_eq!(name, "v1");
                assert!(force);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from(["runner", "snapshot", "list", "--format", "json"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Snapshot {
                command: SnapshotCommands::List { .. }
            }
        ));
        let cli = Cli::try_parse_from(["runner", "snapshot", "rm", "v1"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Snapshot {
                command: SnapshotCommands::Rm { .. }
            }
        ));
    }

    #[test]
    fn dashboard_link_encodes_reserved_characters_in_fragment() {
        let addr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(
            background::dashboard_url(addr, "a+b&c#%?"),
            "http://127.0.0.1:8080/#token=a%2Bb%26c%23%25%3F"
        );
    }

    #[test]
    fn foreground_opt_in() {
        for cmd in ["start", "dashboard"] {
            assert!(matches!(
                Cli::try_parse_from(["runner", cmd, "--foreground"])
                    .unwrap()
                    .command,
                Commands::Start {
                    foreground: true,
                    ..
                } | Commands::Dashboard {
                    foreground: true,
                    ..
                }
            ));
        }
    }

    #[test]
    fn dashboard_parse_defaults_and_alias() {
        use clap::Parser;
        for argv in [vec!["runner", "dashboard"], vec!["runner", "ui"]] {
            let cli = Cli::try_parse_from(argv).unwrap();
            match cli.command {
                Commands::Dashboard {
                    listen,
                    port,
                    foreground,
                    no_open,
                    token,
                    allow_insecure_remote,
                } => {
                    assert_eq!(listen, "127.0.0.1:8080");
                    assert_eq!(port, None);
                    assert!(!foreground);
                    assert!(!no_open);
                    assert_eq!(token, None);
                    assert!(!allow_insecure_remote);
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }
        let cli = Cli::try_parse_from([
            "runner",
            "dashboard",
            "--listen",
            "127.0.0.1:9000",
            "--port",
            "9001",
            "--no-open",
            "--token",
            "secret",
        ])
        .unwrap();
        match cli.command {
            Commands::Dashboard {
                listen,
                port,
                foreground,
                no_open,
                token,
                allow_insecure_remote,
            } => {
                assert_eq!(listen, "127.0.0.1:9000");
                assert_eq!(port, Some(9001));
                assert!(!foreground);
                assert!(no_open);
                assert_eq!(token.as_deref(), Some("secret"));
                assert!(!allow_insecure_remote);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn console_token_prefers_flag_then_env_then_generated() {
        assert_eq!(
            resolve_console_token(
                Some("  abc  ".to_string()),
                Some("env".to_string()),
                "gen".to_string()
            ),
            "abc"
        );
        assert_eq!(
            resolve_console_token(
                Some("   ".to_string()),
                Some(" env ".to_string()),
                "gen".to_string()
            ),
            "env"
        );
        assert_eq!(
            resolve_console_token(None, Some(String::new()), "gen".to_string()),
            "gen"
        );
        assert_eq!(resolve_console_token(None, None, "gen".to_string()), "gen");
    }

    #[test]
    fn machine_attach_mux_flags_parse() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "runner",
            "machine",
            "attach",
            "vm",
            "--mux",
            "--pane",
            "7",
            "--read-only",
            "--takeover",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Machine {
                command: MachineCommands::Attach {
                    mux: true,
                    pane: Some(7),
                    read_only: true,
                    takeover: true,
                    ..
                },
            }
        ));
        // Defaults stay off (legacy attach unchanged).
        let cli = Cli::try_parse_from(["runner", "machine", "attach", "vm"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Machine {
                command: MachineCommands::Attach {
                    mux: false,
                    pane: None,
                    read_only: false,
                    takeover: false,
                    ..
                },
            }
        ));
    }

    #[test]
    fn machine_port_flags_parse_with_loopback_default() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "runner",
            "machine",
            "port",
            "vm",
            "8080",
            "80",
            "--bind",
            "127.0.0.2",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Machine {
                command: MachineCommands::Port {
                    local_port: 8080,
                    guest_port: 80,
                    ..
                },
            }
        ));
        if let Commands::Machine {
            command: MachineCommands::Port { bind, .. },
        } = cli.command
        {
            assert_eq!(bind, "127.0.0.2");
        } else {
            panic!("must parse as machine port");
        }
        // The bind defaults to loopback (never off-host).
        let cli = Cli::try_parse_from(["runner", "machine", "port", "vm", "8080", "80"]).unwrap();
        if let Commands::Machine {
            command: MachineCommands::Port { bind, .. },
        } = cli.command
        {
            assert_eq!(bind, "127.0.0.1");
        } else {
            panic!("must parse as machine port");
        }
    }

    #[tokio::test]
    async fn machine_port_refuses_before_binding() {
        let dir = runner_core::test_support::TempDir::new("cli-port").unwrap();
        let mut config = RunnerConfig::default();
        config.sandbox.machines.dir = Some(dir.path().join("machines"));
        // Bad binds refuse before the runtime is consulted.
        let err = cmd_machine_port(&config, "vm", 8080, 80, "0.0.0.0")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err:?}");
        let err = cmd_machine_port(&config, "vm", 8080, 0, "127.0.0.1")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("guest port"), "{err:?}");
        // Unknown machines refuse before anything binds.
        let err = cmd_machine_port(&config, "ghost", 8080, 80, "127.0.0.1")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("ghost"), "{err:?}");
    }

    /// End-to-end loopback forward: one TCP client through the
    /// driver into one guest session, echoing both ways. The
    /// driver task is aborted (its Ctrl-C arm is the only other
    /// exit, and tests cannot press keys).
    #[cfg(unix)]
    #[tokio::test]
    async fn machine_port_forwards_tcp_to_guest_session() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let dir = runner_core::test_support::TempDir::new("cli-port-fwd").unwrap();
        let uds = dir.path().join("v.sock");
        let driver_uds = uds.clone();
        let driver =
            tokio::spawn(async move { drive_port_forward(&addr, "vm", 80, &driver_uds).await });
        let mut client = None;
        for _ in 0..200 {
            match tokio::net::TcpStream::connect(addr).await {
                Ok(stream) => {
                    client = Some(stream);
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        }
        let mut client = client.expect("driver must listen");
        // Fake guest: dial the session socket and echo 4 bytes.
        let guest = tokio::spawn(async move {
            let path = runner_sandbox::vsock::guest_listen_path(&uds);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let stream = loop {
                match tokio::net::UnixStream::connect(&path).await {
                    Ok(stream) => break stream,
                    Err(_) => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "driver never bound the session socket"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                }
            };
            let (mut read, mut write) = stream.into_split();
            let mut word = [0u8; 4];
            read.read_exact(&mut word).await.unwrap();
            assert_eq!(&word, b"ping");
            write.write_all(&word).await.unwrap();
            write.shutdown().await.unwrap();
            let mut rest = Vec::new();
            read.read_to_end(&mut rest).await.unwrap();
        });
        client.write_all(b"ping").await.unwrap();
        let mut back = [0u8; 4];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");
        client.shutdown().await.unwrap();
        guest.await.unwrap();
        driver.abort();
    }

    #[test]
    fn memory_probe_flags_parse() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["runner", "memory-probe"]).unwrap();
        assert!(matches!(cli.command, Commands::MemoryProbe { .. }));
        let cli = Cli::try_parse_from(["runner", "memory-probe", "--format", "json"]).unwrap();
        if let Commands::MemoryProbe { format } = cli.command {
            assert_eq!(format, "json");
        } else {
            panic!("must parse as memory-probe");
        }
    }

    #[test]
    fn doctor_storage_json_flag_parses() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["runner", "doctor", "--storage-json"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Doctor {
                storage_json: true,
                ..
            }
        ));
        let cli = Cli::try_parse_from(["runner", "doctor"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Doctor {
                storage_json: false,
                ..
            }
        ));
    }

    #[test]
    fn memory_probe_renders_text_and_json() {
        use runner_core::governor::memory::{
            classify_memory_tier, MemoryTelemetry, MemoryTier, SwapZramInfo,
        };
        let telemetry = MemoryTelemetry {
            total_mb: 16000,
            available_mb: 12000,
            free_mb: 8000,
            swap: SwapZramInfo {
                swap_total_mb: 2048,
                swap_free_mb: 2048,
                ..SwapZramInfo::default()
            },
            ecc_available: true,
            psi_some_avg10: Some(1.5),
            ..MemoryTelemetry::default()
        };
        let tier = classify_memory_tier(&telemetry);
        assert_eq!(tier, MemoryTier::Balanced);
        let text = render_memory_probe_text(&telemetry, tier);
        assert!(text.contains("16000 MB total"), "{text}");
        assert!(text.contains("tier balanced"), "{text}");
        assert!(text.contains("25% committed"), "{text}");
        assert!(text.contains("psi_some_avg10: 1.50"), "{text}");
        let json = render_memory_probe_json(&telemetry, tier);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["tier"], "balanced");
        assert_eq!(value["total_mb"], 16000);
        assert_eq!(value["commit_pct"], 25);
        assert_eq!(value["numa_nodes"], 0);
        assert_eq!(value["ecc_available"], true);
        // Zero-total telemetry degrades without dividing by zero.
        let empty = MemoryTelemetry::default();
        let text = render_memory_probe_text(&empty, MemoryTier::Constrained);
        assert!(text.contains("0% committed"), "{text}");
        let json = render_memory_probe_json(&empty, MemoryTier::Constrained);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["commit_pct"], 0);
    }

    #[tokio::test]
    async fn memory_probe_rejects_unknown_format() {
        let err = cmd_memory_probe("yaml").await.unwrap_err();
        assert!(err.to_string().contains("want text|json"), "{err:?}");
    }

    #[test]
    fn dashboard_addr_overrides_port_and_rejects_names() {
        let addr = resolve_dashboard_addr("127.0.0.1:8080", None).unwrap();
        assert_eq!(addr.port(), 8080);
        let addr = resolve_dashboard_addr("127.0.0.1:8080", Some(9001)).unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:9001");
        assert!(resolve_dashboard_addr("localhost:8080", None).is_err());
        assert!(resolve_dashboard_addr("not-an-addr", Some(1)).is_err());
    }

    #[test]
    fn loopback_listen_allows_local_and_refuses_remote() {
        let local = resolve_server_listen("127.0.0.1:8080", false).unwrap();
        assert!(local.ip().is_loopback());
        let v6 = resolve_server_listen("[::1]:8080", false).unwrap();
        assert!(v6.ip().is_loopback());
        let dash = require_loopback_listen(
            resolve_dashboard_addr("127.0.0.1:8080", None).unwrap(),
            false,
        )
        .unwrap();
        assert!(dash.ip().is_loopback());
        let err = resolve_server_listen("0.0.0.0:8080", false).unwrap_err();
        assert!(err.to_string().contains("non-loopback"), "{err}");
        let remote = require_loopback_listen("0.0.0.0:8080".parse().unwrap(), false).unwrap_err();
        assert!(
            remote.to_string().contains("--allow-insecure-remote"),
            "{remote}"
        );
        let allowed = resolve_server_listen("0.0.0.0:8080", true).unwrap();
        assert_eq!(allowed.to_string(), "0.0.0.0:8080");
        let dash_remote =
            require_loopback_listen("192.168.1.10:8080".parse().unwrap(), true).unwrap();
        assert_eq!(dash_remote.to_string(), "192.168.1.10:8080");
    }
}

# Security

`runner` executes untrusted CI on a workstation. Isolation is the
product: a job must not read the operator's home directory, reach
RFC 1918 hosts, or freeze the desktop. This page is the reporting
path and the record of Candidate L (Fortress Runner).

The installable release is **2.33.0**. Candidate L remediations
below shipped in 2.30.0; later releases keep those boundaries.

v2.33.0 refuses group- or world-readable credential files, scopes
the HA replication token to replicate and lease routes, and keeps
unauthenticated `/health` to status and version. Plain-HTTP
`runner server` and `runner dashboard` binds stay on loopback
unless `--allow-insecure-remote` is set.

These limits remain after v2.33.0:

- Windows WFP package-SID scoping across restricted profiles and
  child executables is not complete.
- Linux nftables egress is still host-wide, and containers still
  share the default network namespace.
- macOS Seatbelt does not enforce RFC 1918 egress.
- Installers check the SHA-256 sidecar. They do not enforce the
  GitHub attestation.

## Reporting a vulnerability

Email the maintainers with a description, the affected commit, and
a minimal reproduction. Please do not open a public issue for an
unfixed sandbox escape, credential leak, or remote code execution
bug. Give the project a reasonable window to ship a fix before any
public write-up.

Do not include live tokens, JIT configs, or customer repositories
in the report. A synthetic job and a loopback reproduction are enough.

## Isolation boundaries

| Tier | Where | What it confines |
| --- | --- | --- |
| Tier-1 MicroVM | Linux Firecracker | Guest kernel, vsock-only host channel, no host filesystem mounts of `/home` |
| Tier-2 OCI | Linux namespaces + rootless OCI | User-namespace rootfs, CDI devices only when explicitly requested, `/dev/kvm` bounded |
| Tier-2 Seatbelt | macOS | Seatbelt profile around the worker; no Firecracker |
| Tier-3 Process | All hosts | Process-group / Job Object limits. Windows egress uses WFP. This tier is not a substitute for Tier-1 or Tier-2 |

Egress filtering blocks RFC 1918 and link-local targets, including
IPv4-mapped IPv6, only when kernel enforcement is live: nftables on
privileged Linux, WFP on Windows, and Seatbelt network verbs on
macOS. Unprivileged Linux installs cannot attach nftables; those
hosts hold a canary-checked filter program and do not drop packets
in the kernel. Strict and untrusted jobs refuse to start unless
live enforcement is present. Local non-strict `runner exec` may
still run in canary mode. The HTTP mesh relay is a
coordinator-authenticated datagram forwarder. It does not decrypt
Noise and it does not widen the sandbox.

## Candidate L remediations

- **Phase 1** (`6e371ef`). Sensitive-mount and OCI whiteout
  boundaries fail closed under an adversarial suite. A layer cannot
  plant a file outside the rootfs by walking `..`, a symlink, or a
  whiteout.
- **Phase 2** (`7a5a160`, follow-up `b1c6407`). Mapped-v6 egress
  matches the IPv4 block list on eBPF, nftables, and WFP. Mount
  admission walks symlinks in linear time, folds secret keys, and
  cancels a handoff that loses its workspace.
- **Phase 3** (`43fe4a0`). Resource exhaustion and credential
  hygiene: cgroup `pids.max` / Windows `ActiveProcessLimit`,
  streaming download aborts, ZIP-bomb preflight, and `TokenStore`
  mode `0600` (owner-only DACL on Windows).
- **Phase 4** (`0a5d142`, `7ad83ed`). Two overflows found before
  the fuzz gate landed:
  - MCP `throttle_runner` multiplied `duration_minutes * 60` and
    added the result to `Instant`, which aborts under
    `panic = "abort"`. The handler now uses `checked_mul` and the
    reservation duration cap. `set_throttle` uses
    `Instant::checked_add`. An overflowing value is JSON-RPC
    `-32602`, not a process abort.
  - Actions cache `Content-Range` computed `end - start + 1` and
    `offset += chunk.len()`. A span of `0-18446744073709551615`
    overflowed. The parser rejects overflow with 400 and a span
    over 32 MiB with 413 before any byte is streamed.
  - Stable verification is `tests/test_fuzz_corpus.rs`: it replays
    `fuzz/corpus/` and runs 2_000 deterministic SplitMix64
    mutations through the same six drivers the libFuzzer targets
    call, including `secret_proxy_and_tls_sni`. `fuzz/` is its own
    Cargo workspace (`libfuzzer-sys` is not in the root lockfile)
    and is ready for nightly runs.

## Running the nightly fuzz targets

Install nightly and `cargo-fuzz` on a machine that already builds
this repository. From the repository root:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz build
cargo +nightly fuzz run oci_unpack_and_zip -- -max_total_time=15
cargo +nightly fuzz run git_credential -- -max_total_time=15
cargo +nightly fuzz run mcp_jsonrpc -- -max_total_time=15
cargo +nightly fuzz run registry_and_http_framing -- -max_total_time=15
cargo +nightly fuzz run mesh_stun_cdi_wire -- -max_total_time=15
cargo +nightly fuzz run secret_proxy_and_tls_sni -- -max_total_time=15
```

Point `-artifact_prefix` outside `fuzz/corpus/` so a crash dump does
not become a curated seed. The stable suite does not require
nightly. `cargo test --workspace --all-features` already runs
`tests/test_fuzz_corpus.rs`.

## Release verification

Release archives ship a `.sha256` sidecar and a GitHub build
provenance attestation. The checksum detects corruption. Verify
the attestation before trusting a download:

```bash
gh attestation verify runner-v2.33.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo runnerhq/runner
```

`install.sh` pins `VERSION` and checks the sidecar. `install.ps1`
pins `v2.33.0` unless `-Version` is set, and it replaces
`runner.exe` only after the sidecar matches.

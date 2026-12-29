# Operations runbook

Commands and files below are the ones the `runner` binary and its
config actually implement. Paths are the Unix defaults
(`~/.config/runner/`). On Windows the same names live under
`%APPDATA%\runner\`.

## Install, upgrade, rollback

Linux, from a checkout:

```bash
./install.sh              # current user: ~/.local/bin + user systemd unit
sudo ./install.sh         # system: /usr/local/bin + system unit
./install.sh --dry-run
./install.sh --uninstall  # removes the unit and binary; keeps config and data
runner service install    # enable and start the user unit
runner service status
runner service stop
runner service start
runner service uninstall
```

macOS (Apple Silicon): `./install.sh` installs
`runner-darwin-arm64.tar.gz` and a `com.runner.coordinator.plist`
launchd agent (`~/Library/LaunchAgents`, or
`/Library/LaunchDaemons` for a system install) via `launchctl load`
and `launchctl unload`. Intel Macs are refused by the installer.

Windows, no admin:

```powershell
.\install.ps1 -Version v2.31.0
```

`-Version` accepts `vX.Y.Z` or `X.Y.Z`. An empty value installs the
pinned `v2.31.0` release. The script checks the published `.sha256`
sidecar on a staged download before it replaces `runner.exe` and
updates the user `PATH`. Confirm the GitHub attestation with
`gh attestation verify` when `gh` is available.

Upgrade order on a mesh:

- Across the v1.6.0 announce boundary, upgrade coordinators first.
  A v1.6.0 coordinator still serves older peers. An older coordinator
  rejects a v1.6.0 announce (`deny_unknown_fields`).
- Across the v1.7.0 job-offer boundary, upgrade peers first. A v1.7.0
  offer carries the repo cache scope. An older peer rejects that
  offer; the coordinator falls back in the same tick.

Roll a host back by re-running the installer or `install.ps1` with the
previous release tag, then `runner service stop` and `runner service
start` (Linux) or `launchctl unload` / `launchctl load` (macOS).
Config, the env file, and cache data are left in place.

## TLS in front of the mesh relay

`[mesh] relay_listen` is cleartext HTTP (`IP:port`). Loopback and
RFC1918 binds warn in `runner doctor`. A public or unspecified bind
(`0.0.0.0`, a public address) warns, and `runner doctor --strict`
fails that check. Terminate TLS on a proxy and point joiners at
`[mesh] relay_url = "https://…"`.

```toml
[mesh]
peer_port = 48717
relay_listen = "127.0.0.1:48718"
```

Nginx:

```nginx
server {
    listen 443 ssl;
    server_name mesh.example.com;
    ssl_certificate     /etc/ssl/mesh.crt;
    ssl_certificate_key /etc/ssl/mesh.key;
    location / {
        proxy_pass http://127.0.0.1:48718;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
    }
}
```

Caddy:

```caddy
mesh.example.com {
    reverse_proxy 127.0.0.1:48718
}
```

Then:

```bash
runner doctor --strict
```

## HA active/standby

`[ha]` is off unless `enabled = true`. The storage seam is
`HaBackend`. The built-in backend is `FileHaBackend`: an atomic
checkpoint (temp file, sync, rename, directory sync, one-line WAL)
under `[ha] checkpoint_path`. An unset `checkpoint_path` stays on the
memory backend. `--strict` requires both `node_id` and
`checkpoint_path`.

```toml
[ha]
enabled = true
node_id = "coord-a"
role = "active"
lease_ttl_ms = 15000
standby_url = "http://10.0.0.8:8080"
checkpoint_path = "/var/lib/runner/ha"
```

The replication bearer is `[ha] replication_token`, or
`RUNNER_HA_TOKEN` when the config value is empty. Do not log it.

Control-plane routes:

- `GET /api/v1/ha/status`
- `POST /api/v1/ha/replicate`
- `POST /api/v1/ha/promote`
- `POST /api/v1/ha/step-down`

`term` is the fencing epoch. It increases when a new holder takes the
lease or the current holder steps down. `validate_fence` fails closed
for every other combination of holder, term, role, and expiry, which
is what stops a split brain after a second promote. Runners that are
not in the restored checkpoint re-register with
`POST /api/v1/runners/register` (Operator bearer, or the live
node token when refreshing an existing id) and keep liveness with
`POST /api/v1/runners/heartbeat`. `GET /api/v1/fleet` requires a
Viewer session or the console bearer.

## Backup inventory

Copy these before an upgrade or a host rebuild:

| Path | What it holds |
| --- | --- |
| `~/.config/runner/env` | Provider tokens (`0600`) |
| `~/.config/runner/config.toml` | Host config, including `[mesh] secret` and `node_key` |
| `~/.config/runner/invite-nonces.json` | Used mesh invite nonces (sibling of the config path) |
| `~/.config/runner/audit.jsonl` | Hash-chained audit trail (`RUNNER_AUDIT_LOG` overrides) |
| `~/.config/runner/fleet-policy.toml` | Tenant ceilings and burst gates |
| `[ha] checkpoint_path` | FileHaBackend checkpoint directory, when set |

`runner audit verify` checks the chain. `runner policy inspect` prints
the loaded ceilings.

## Key rotation

Stop the daemon, replace the secret, start it again. Old bearers and
invites die with the value they were signed under.

- GitHub PAT or app token: `runner auth github --token <new>`.
- GitLab runner token: `runner auth gitlab --token <new>`.
- Bitbucket OAuth consumer: `runner auth bitbucket --client-id <id> --client-secret <sec>`.
- Mesh HMAC: replace `[mesh] secret` (hex, at least 16 bytes) in
  `config.toml`. Mint new invites with `runner mesh invite` and have
  peers `runner join` again.
- WireGuard node key: delete `[mesh] node_key` and start the daemon.
  `ensure_node_keypair` writes a new key only when the field is
  absent. A malformed stored key is an error and is not replaced.
  Peers must be re-invited so they learn the new public key
  (`runner join --coordinator-pubkey`).
- OIDC: restart `runner server` with the new `--oidc-issuer`,
  `--client-id`, and `--client-secret`.
- HA replication: replace `[ha] replication_token` or
  `RUNNER_HA_TOKEN` on both sides.
- Local console: `runner dashboard --token <new>`.

## Prometheus alerts

`GET /metrics` on the control plane (`runner server`) is Prometheus
text 0.0.4. It is Viewer-authenticated and 404s when
`[telemetry] prometheus_enabled` is false. A missing daemon socket
reports zeros for the snapshot-derived series. `runner_mesh_peers` is
the `wan_peers` array length from that snapshot.

Counters and gauges, all labeled `service`:

- `runner_jobs_completed`
- `runner_jobs_failed`
- `runner_cache_hits`
- `runner_cache_misses`
- `runner_cache_bytes`
- `runner_cas_puts`
- `runner_cas_gets`
- `runner_governor_cpu_ratio`
- `runner_governor_vram_bytes`
- `runner_mesh_peers`

Histograms (cumulative `_bucket{service,le}`, plus `_sum` and
`_count`). Bounds are `0.005`, `0.025`, `0.1`, `0.5`, `2`, `10`,
`60`, `+Inf`:

- `runner_queue_wait_seconds`
- `runner_sandbox_start_seconds`
- `runner_cas_op_seconds`

Example alert: page when failures dominate a short window.

```yaml
groups:
  - name: runner
    rules:
      - alert: RunnerJobsFailing
        expr: increase(runner_jobs_failed[15m]) > increase(runner_jobs_completed[15m])
        for: 10m
      - alert: RunnerCacheMissHeavy
        expr: increase(runner_cache_misses[15m]) > 10 * increase(runner_cache_hits[15m])
        for: 15m
      - alert: RunnerGovernorSaturated
        expr: runner_governor_cpu_ratio > 0.4
        for: 10m
      - alert: RunnerQueueSlow
        expr: histogram_quantile(0.99, sum by (le) (rate(runner_queue_wait_seconds_bucket[15m]))) > 60
        for: 15m
```

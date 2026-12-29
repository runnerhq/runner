# Local benchmark baseline

Command:

```bash
target/release/runner bench --suite all --warmup 3 --iterations 200 --format markdown
```

Host:

- CPU: AMD E2-6110 APU with AMD Radeon R2 Graphics, 4 cores, 1500 MHz max
- OS: Linux fedora 7.2.11-300.fc45.x86_64 #1 SMP PREEMPT_DYNAMIC Thu Oct 15 17:29:26 UTC 2026 x86_64 GNU/Linux
- Filesystem: btrfs on `/dev/sda3`, mounted at `/home` with `compress=zstd:1`

This table is one run on that machine. It is a local baseline, not a comparison across hardware.

```text
# runner bench

host: linux x86_64 cores 4 wsl2 false

| suite | iterations | min_us | p50_us | p95_us | p99_us | max_us | ops_per_sec | mb_per_sec |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cow | 200 | 1105 | 1255 | 1499 | 2027 | 2221 | 778.3166855480457 | 0 |
| cas | 200 | 1532 | 1896 | 2284 | 2522 | 2749 | 524.3073515175934 | 68.722013178114 |
| flake | 200 | 6 | 18 | 20 | 45 | 59 | 54079.79311234347 | 0 |
| ha | 200 | 47131 | 48828 | 49873 | 50398 | 50870 | 20.50429050084771 | 0 |
```

## Local baseline on this host

Command:

```bash
/data/tmp/rust-z1/release/runner bench --suite all --warmup 3 --iterations 200 --format markdown
```

Host:

- CPU: AMD EPYC, 4 cores
- OS: Linux 6.18.60 x86_64 GNU/Linux
- Kernel: 6.18.60 SMP PREEMPT_DYNAMIC
- Filesystem: ext4 on `/dev/vdb`, mounted at `/data`

The proxy suite measures loopback TCP connect, HTTP head parse, constant-time Basic auth, cross-host placeholder 403 refusal, and RFC 9112 lingering close, with zero external network and zero upstream SSRF bypass. This table is one run on that machine. It is a single-host baseline, not a cross-hardware comparison.

```text
# runner bench

host: linux x86_64 cores 4 wsl2 false profile release fs ext cow_native false

| suite | iterations | min_us | p50_us | p95_us | p99_us | max_us | ops_per_sec | mb_per_sec | iqr_us | mad_us |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cow | 200 | 76 | 83 | 151 | 203 | 309 | 10851.687651750679 | 0.9549485133540597 | 9.115 | 4.2 |
| cas | 200 | 985 | 2403 | 6114 | 7688 | 8122 | 339.7502656838584 | 44.53174682371469 | 2101.76675 | 803.39 |
| flake | 200 | 1 | 3 | 3 | 4 | 6 | 322757.6412871575 | 0 | 0.16 | 0.08 |
| ha | 200 | 4413 | 4651 | 5903 | 6570 | 7991 | 207.38614034276367 | 0 | 265.4585 | 106.8845 |
| proxy | 200 | 67 | 127 | 1312 | 2631 | 4632 | 2693.348267410807 | 0 | 260.93975 | 50.375 |
```

## Post-AG3 buffered-read proxy baseline

Command:

```bash
/data/tmp/rust-z1/release/runner bench --suite proxy --warmup 3 --iterations 200 --format markdown
```

Host:

- CPU: AMD EPYC, 4 cores
- OS: Linux 6.18.60 x86_64 GNU/Linux
- Kernel: 6.18.60 SMP PREEMPT_DYNAMIC
- Filesystem: ext4 on `/dev/vdb`, mounted at `/data`

This table is one run on that machine after the buffered-read proxy path. It is a single-host baseline, not a cross-hardware comparison.

```text
# runner bench

host: linux x86_64 cores 4 wsl2 false profile release fs ext cow_native false

| suite | iterations | min_us | p50_us | p95_us | p99_us | max_us | ops_per_sec | mb_per_sec | iqr_us | mad_us |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| proxy | 200 | 44 | 47 | 56 | 94 | 165 | 19744.445665309337 | 0 | 4.60125 | 1.5325 |
```


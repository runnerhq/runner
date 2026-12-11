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

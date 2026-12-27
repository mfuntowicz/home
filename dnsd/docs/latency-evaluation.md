# DNS latency evaluation: instrumentation, isolation, saturation

Date: 2026-12-25. This document records measurements and commands for the
server-side cache-hit evaluation. Host/Ventuno measurements below are real
observations for the stated local controlled upstream and are not G6 hardware
release qualification. Ventuno AI overlap used the existing `omni-bench-a78c`
binary with the pinned Q4_0 backbone and HMX W8A8 route.

## Implemented tools

- `dnsd serve --latency-report PATH` (new opt-in instrumentation in
  `dnsd/src/timing.zig`, `server.zig`, `main.zig`): bounded nanosecond
  histograms for `decode`, `policy`, `cache_lookup`, `render_encode`, `sink`,
  `total`, and a separate `cached_total` histogram. The JSON report is written
  atomically on graceful shutdown. Percentiles use nearest-rank bucket
  estimates (under 3.125% relative error). The maximum and the number of hits
  at or above the strict 100 µs threshold (`cached_at_or_above_100us`) are
  exact. `cached_total` ends at synchronous delivery to the sink, not network
  receipt. `output_drops` counts known delivery failures; `pending_udp_replies`
  counts sends still unresolved after the shutdown drain. Disabled
  instrumentation takes no clock samples.
- `dnsd/tools/upstream_sim.py`: deterministic loopback UDP+TCP upstream
  simulator with configurable per-request latency (500 ms used below), TTLs,
  deterministic `192.0.2.0/24` answers and NXDOMAIN suffixes; writes readiness
  and shutdown statistics.
- `dnsd/tools/dns_load_bench.py`: controlled cache-hit isolation,
  concurrent-miss, sustained concurrency ramp and AI-command overlap modes;
  emits `summary.json` and bounded `raw.jsonl` with client and server-side
  verdicts. The server target applies to the maximum, not p99. Missing server
  telemetry, reported drops, or unresolved UDP sends prevent a passing server
  verdict. Older reports without delivery counters are still accepted.
- `dnsd/tools/fair_pihole_bench.py`: paired resolver comparison wrapper that
  requires matching upstream identity and explicit equivalent-path evidence;
  otherwise it marks the comparison unfair while still retaining the paired
  evidence.

## Local controlled result: 500 ms upstream, concurrent misses and hits

Command (host, ReleaseSafe native `dnsd`):

```sh
python3 -B dnsd/tools/dns_load_bench.py \
  --output "$OUT" --upstream-latency-ms 500 --duration-s 8 \
  --hit-concurrency 2 --miss-concurrency 16 --timeout-ms 1500
```

- Status: `complete`; cache hits verified (`cached_total` count > 0).
- 278,791 cache-hit probes, 0 failures, 34,755 hit QPS while 16 unique misses
  were in flight at 501 ms median upstream latency. Miss load: 256/256
  successful, p50 501.3 ms.
- Server-side cache-hit `cached_total`: p50 **4.9 µs**, p95 **5.8 µs**,
  p99 **13.3 µs**, max **319.9 µs**.
- Stage p50s: decode 0.215 µs, policy 2.047 µs, cache lookup 0.135 µs,
  render/encode 0.119 µs, sink 1.791 µs, total 4.863 µs.
- Client-side cache-hit probes: p50 45.1 µs, p95 50.8 µs, p99 83.2 µs, max
  1.73 ms.

The bounded 16-miss workload stayed within existing `dnsd` coalescer
capacity; no coalescer or config default was changed.

## Ventuno controlled result (AArch64, local high port)

The same `dns_load_bench.py`, `upstream_sim.py`, and an AArch64 ReleaseSafe
`dnsd` built with `-Dcpu=cortex_a55` were deployed to a user-owned temp
directory on `ventuno-01`. No system service or router configuration was
changed.

### Baseline: 500 ms upstream, 16 concurrent misses

- Status: `complete`; 108,034 cache-hit successes, 0 failures, 10,678 hit QPS;
  320/320 misses succeeded at 504.5 ms p50.
- Server-side cache-hit `cached_total`: p50 **23.0 µs**, p95 **163.8 µs**,
  p99 **327.7 µs**, max **742.9 µs**.
- Client-side hits: p50 74.1 µs, p95 869.0 µs, p99 1.42 ms.

### Simultaneous DSP inference (HMX Q4) and 500 ms upstream load

AI command (active for the full 15 s measurement window, exit 0):

```sh
env HOME_LFM3_BACKBONE=/home/mfuntowicz/.local/share/home/ai-models/lfm3-omni/backbone/LFM3-Omni-2B-Q4_0.gguf \
    DSP_LIBRARY_PATH=/tmp/h5-prof-20261225 \
    /tmp/h5-prof-20261225/omni-bench-a78c \
    --hmx-q4 --long-prefill 512 --warmup 1 --iterations 1 --threads 4 --json
```

- Unpinned `dnsd` (naturally scheduled by the kernel): 186,482 cache-hit
  successes, 0 failures, 12,306 QPS; 480/480 misses at 504.4 ms p50.
- Server-side cache-hit `cached_total`: p50 **22.0 µs**, p95 **167.9 µs**,
  p99 **262.1 µs**, max **2.13 ms**.
- Stage p50s during AI overlap: decode 0.847 µs, policy 9.727 µs, cache
  lookup 0.575 µs, render/encode 0.471 µs, sink 9.215 µs, total 22.5 µs.
- Client-side hits during AI overlap: p50 72.1 µs, p95 462.2 µs, p99
  729.6 µs.
- Little-core-pinned (`taskset -c 4-7`, matching the intended efficiency-core
  deployment) with the same AI overlap: p50 **135.2 µs**, p95 **258.0 µs**,
  p99 **303.1 µs**, max 927.8 µs server-side; 3,750 QPS. Pinning to A55
  raises the cache-hit floor above 100 µs.

Interpretation: the server-side median cache hit is well below 100 µs on the
unpinned comparison, but the strict <100 µs target is **not met for the tail
(p95/p99)** on Ventuno, nor for the A55-pinned run. The dominant measured
stages are policy evaluation and the sink/send queue; cache lookup itself is
sub-microsecond.

## Sustained throughput / saturation on Ventuno

```sh
python3 -B dns_load_bench.py --mode sustained \
  --dnsd-bin .../dnsd-a55-wrap --upstream-sim .../upstream_sim.py \
  --upstream-latency-ms 500 --levels 1,2,4,8,16,32,64 \
  --step-seconds 2 --timeout-ms 1000 --output "$OUT"
```

With the A55-pinned wrapper, the ramp was complete with 0 failures. Observed
saturation: last improving level 32 at **9,966 QPS**; level 64 reached 8,250
QPS with p99 rising from 3.85 ms to 16.18 ms, reported as `p99_limit`
saturation. This measures the client/server loopback path and the pinned
process, not an isolated single-tap or G6 release qualification.

## Fair Pi-hole comparison status

A paired run from Ventuno against Pi-hole (`192.168.1.2:53`) and the deployed
dnsd (`192.168.0.209:53`) completed with `fair_pihole_bench.py`, but the tool
reported **unfair** (`upstream_mismatch`, `path_not_equivalent`). The deployed
dnsd configuration is root-only and Pi-hole's upstream was not user-inspectable,
and the two listeners are reached over different network paths. Paired numbers
were retained but are not presented as a fair comparison. A fair comparison
requires matching upstream configuration plus same-client/same-path endpoints
with evidenced attestation; this is a configuration dependency for the
operator.

## Residual risks / next measurements

- The server-side report is opt-in and aggregates only synchronous reply
  stages; pending upstream-miss latency is intentionally excluded from
  `cached_total`.
- Ventuno measurements are local loopback process runs on a busy system;
  they do not include production firewall/VLAN path or live WAN traffic.
- The strict <100 µs target fails at Ventuno p95/p99; reduce policy/sink tail
  cost or adjust the target/affinity before claiming acceptance.
- AI overlap uses the existing local Q4 model and HMX route; no new model or
  hardware claim is made.

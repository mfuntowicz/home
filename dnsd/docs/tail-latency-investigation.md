# dnsd tail-latency investigation (Ventuno)

Date: 2026-12-26. Controlled loopback measurements on Ventuno Q, ReleaseSafe
dnsd, 500 ms deterministic upstream. Evidence owners: `/tmp/dnsd-tail.sixChZCg/`
and `/tmp/dnsd-audit.XhXOckdQ/`; no production service or router changes were
made.

## Result

The server-side cached-request median is far below 100 µs, but the strict
<100 µs target fails for tails under content and especially on A55.

| Metric (µs, p50 / p95 / p99 / max) | Unpinned + active DSP inference | A55 4–7 pinned + inference |
|---|---:|---:|
| `cached_total` | 24.1 / 45.1 / 120.8 / 983.0 | 108.5 / 245.8 / 311.3 / 1,342.3 |
| policy | 10.2 / 17.4 / 44.0 / 390.5 | 38.9 / 102.4 / 147.5 / 990.3 |
| cache lookup | 0.6 / 1.2 / 3.7 / 85.4 | 3.3 / 7.4 / 9.7 / 127.3 |
| sink | 10.0 / 22.0 / 60.4 / 343.8 | 48.1 / 131.1 / 172.0 / 734.4 |
| client hit | 78.5 / 169.7 / 848.9 / 6,130.6 | 309.1 / 884.6 / 1,354.6 / 7,928.8 |

Both instrumented overlap runs had 128/128 successful misses, 16 peak misses,
zero cache-hit failures, and 173/176 verified cDSP invocations inside the DNS
window. Miss medians were 503.7/507.0 ms.

## Attribution

- Core placement and synchronous server work dominate the broad server tail.
  A hit-only control pinned to CPU 0 gave p99 38.9 µs; pinned to A55 CPU 4 it
  gave 385.0 µs. No upstream wait is required to reproduce this tail.
- Unpinned overlap saw the DNS thread migrate to A55 in 169/275 scheduler
  samples vs 1/212 without AI. Pinning DNS to the big cores accumulated 1.56 s
  runnable delay and client p99 3.62 ms despite 106.5 µs server p99.
- A55 userspace `perf` found 174/840 samples in `memcpyFast`: 85 from
  `findLocalRecord` (`server.zig:1370`) and 55 from `findReentry` (`:2300`),
  both by-value policy slot scans. `resolveIdentity` added 7.86% self time.
  These are optimization candidates, not proof of an individual slow request.
- `timing.zig` reports every percentile and exact max; histograms are marginal,
  not correlated per request. Pending upstream waits are excluded from
  `cached_total`.

## Six requested evaluation tracks

1. Per-stage instrumentation: pass; all six histograms populated.
2. Deterministic upstream simulation: pass; 6/6 tests, 500 ms injection,
   104/104 answers, peak 16 concurrent, one upstream query per warmed name.
3. Cache-hit isolation under concurrent upstream load: partial; isolation
   verified, strict <100 µs fails at p95/p99.
4. Fair Pi-hole comparison: blocked. Pi-hole API returns HTTP 401; dnsd config
   is inaccessible (`/etc/dnsd` root/dnsd permissions); downstream paths differ
   (Wi-Fi gateway vs loopback). Upstream identities are unknown, not proven
   equal. No fair paired claim is made.
5. Sustained throughput/saturation: pass for short ramp. A55 ramp reached
   ~9.7k QPS plateau at 32 lanes; no soak qualification.
6. Simultaneous DSP inference + DNS: pass for overlap; active HMX RPCs were
   verified inside each DNS window.

## Next optimization candidates

1. Replace by-value policy slot scans in `findLocalRecord`/`findReentry` with
   compact indices or pre-hashed read-only lookup tables.
2. Reduce the policy stage's data-copy footprint and measure cache-miss impact
   on A55 with the same 500 ms miss load.
3. Avoid A55 affinity for tail-sensitive DNS unless policy/sink costs are
   reduced first; unpinned execution had better p95/p99 but observed migrations
   under AI load.

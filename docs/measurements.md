# Measurements and handoff

This document records the host-simulation measurement and soak work for `homed`.
All numbers below were produced by `tests/measurements.py` on the development
host. They are **host simulations only**. No VENTUNO Q board, BlueZ adapter,
Hue bridge, Daikin unit, Somfy gateway, HF account or Internet service was used.

## Scope and reproducibility

- Harness: `tests/measurements.py`
- Runtime measurement hooks: `src/core/runtime_measure.zig` plus minimal
  instrumentation in `src/core/runtime.zig`
- Opt-in runtime flags:
  - `--measure PATH` / `HOME_MEASURE`: JSONL stage samples and final summary
  - `--io-backend auto|fallback` / `HOME_IO_BACKEND`
- The harness is standard-library Python, offline and deterministic. It creates
  temporary directories, removes them on success, and leaves no background
  process or listener after a normal run.
- Device, clock, storage, BlueZ, Hub and AI dependencies are simulated or
  loopback-only. `127.0.0.1:<port>` endpoints are used for the fake Hub and AI
  services; no URL-like hostnames appear in harness arguments.

## Environment

Measured host:

- OS: Linux
- Kernel: `6.18.58.1-microsoft-standard-WSL2`
- Architecture: `x86_64`
- Runtime class: WSL2 x64 host simulation

Toolchain/runtime versions observed for this work:

- Zig: `0.17.1` (`~/.zig/latest/zig`)
- Rust: `1.100.0`
- Bun: `1.5.0`
- Python: `3.15.3`
- Vendored SQLite: `3.55.0` (`vendor/sqlite/sqlite3.h`)

The measurement runtime records the kernel release and selected I/O backend in
each JSONL summary.

## Measurement method

The deterministic workload replays hallway motion/illuminance stimulus through
`--sim-stimulus`, uses the file-driven `--sim-clock`, and actuates a simulated
Hue lamp. Each cycle produces:

1. a motion-high edge decision and lamp-on command;
2. a motion-low observation that arms the release timer;
3. a release decision and lamp-off command at the timer deadline.

The runtime hooks record host monotonic nanosecond timestamps at:

- **event receipt**: successful observation enqueue from stimulus application;
- **rule decision**: start of the first rule action's durable intent
  persistence, immediately after conditions pass and the command is accepted;
- **durable dispatch**: driver execution entry after the intent is durably
  committed and dispatch revalidation succeeds;
- **device confirmation**: fresh readback evidence returned for the command, or
  confirmed outcome persistence when no separate readback timestamp exists.

The harness also records:

- command pending queue age (`durable intent done -> dispatch start`);
- observation queue wait (`last pump start -> receipt`);
- storage writer queue depth/age peaks sampled each tick;
- RSS samples, first/peak/last;
- engine/command/storage/Bluetooth/replication/AI/history counters;
- dropped observations, command busy rejections, storage drops and durability
  failures.

Percentiles are nearest-rank over the recorded samples. Sample counts are
reported with every table. No latency values are estimates.

Prefilled history is created by starting `homed` once to establish the real
registry/schema/capabilities/rule, then seeding 5,400 historical samples, 1,200
historical events and 132 history-dirty buckets. No historical command rows are
seeded, so the replay cannot collide with retained command IDs.

## Workload command

The accepted workload measurement run used:

```text
python3 tests/measurements.py --workload-only --cycles 5 --json /tmp/home-measure-final.json
```

It completed with exit status 0 in approximately 15.5 seconds on the host
(per-configuration workload runs ~1.9–3.9 s each). The run replayed the same
5-cycle workload for each configuration. Empty and prefilled histories used
identical simulator state, clock, rules and stimulus sequences. AI and
archiving were enabled only for the `ai-archive` configurations; the fake AI
backend reported `cpu_fallback` with `cpu_execution`, which is explicitly a
simulated host result.

## Workload latency results

Five rule cycles per configuration produced 5 fired edge decisions per row.
Times are milliseconds; `p50/p99` uses nearest-rank percentiles. RSS peak is
binary MiB (1 MiB = 1,048,576 B).

| configuration | n | receipt→decision p50/p99 | decision→dispatch p50/p99 | dispatch→confirm p50/p99 | command queue p50/p99 | RSS peak MiB |
|---|---:|---:|---:|---:|---:|---:|
| empty-baseline | 5 | 0.342 / 0.370 | 0.980 / 1.139 | 1.132 / 3.304 | 0.059 / 0.205 | 27.05 |
| prefilled-baseline | 5 | 0.316 / 0.343 | 0.858 / 0.955 | 1.011 / 1.038 | 0.061 / 0.133 | 28.51 |
| empty-ai-archive | 5 | 0.396 / 0.410 | 0.947 / 1.192 | 1.032 / 1.318 | 0.065 / 0.155 | 27.25 |
| prefilled-ai-archive | 5 | 0.335 / 0.392 | 0.887 / 1.013 | 1.035 / 1.195 | 0.061 / 0.248 | 28.68 |
| empty-io-fallback | 5 | 0.334 / 0.368 | 0.934 / 1.058 | 1.029 / 1.242 | 0.086 / 0.138 | 27.05 |
| prefilled-io-fallback | 5 | 0.355 / 0.400 | 0.897 / 1.078 | 1.067 / 1.114 | 0.068 / 0.166 | 28.43 |

Every workload row reported:

- 10 confirmed commands and 10 simulator writes for 5 cycles;
- zero dropped observations and observation gaps;
- zero busy command rejections;
- zero storage drops and durability failures;
- complete measurement sample buffers.

The prefilled runs carried the seeded history above. The archive-enabled runs
sealed and verified at least one completed UTC day through the loopback fake
Hub. The AI-enabled runs used the loopback fake inference endpoint and reported
a simulated CPU fallback, not native NPU acceptance.

## Restart time

Restart time was measured from process launch to the first ready local IPC
snapshot after a clean shutdown, three times per history state:

| history | samples | min ms | p50 ms | p95 ms | p99 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|
| empty | 3 | 46.245 | 46.615 | 67.085 | 67.085 | 67.085 |
| prefilled | 3 | 147.431 | 147.574 | 147.729 | 147.729 | 147.729 |

These are host-process restart measurements, not board cold-boot measurements.

## io_uring versus fallback

The same workload was run with the actual shared I/O backend selected
automatically and with `--io-backend fallback`. The runtime probe/workload
result recorded:

- auto run: `linux_io_uring`, fallback reason `none`; 9 operations submitted
  (read 6, write 1, accept 1, connect 1), 0 fallback runs;
- fallback run: `fallback`, fallback reason `forced_fallback`; 9 operations
  submitted, all 9 served by the fallback path;
- identical deterministic I/O workload event sequence (10 events) and SHA-256
  digest `992ca87be88b20ae303796695ae973dbb689920b398234ab3a87b3fd054cd9ca`;
- identical empty-workload state/effect signature (the per-boot random rule
  command IDs are normalized to stable positions before hashing);
- zero fallback runs on the auto path, 9 fallback runs on the forced-fallback
  path;
- clean shutdown with zero active I/O operations after shutdown.

The runtime I/O workload exercises deterministic pipe reads/partial reads,
EOF, deadline timeout, cancellation and late byte, write/read symmetry, and
abstract Unix-socket accept/connect through the same `h.IoService` used by the
runtime. Existing `src/home/io.zig` tests additionally cover unsupported
opcodes, test-backend completion injection, submission saturation,
cancellation races, stale late completions, backpressure and shutdown draining;
those fault paths are referenced rather than duplicated here.

## Soak status

The soak harness exercises:

- BLE battery enrollment and notification, BlueZ restart, blocked adapter and
  absent adapter recovery with simulated clock advancement;
- repeated remote connector disconnect/reconnect cycles over `remote.sock`,
  including local rule activity while the connector is down;
- large-batch sensor/storage pressure;
- repeated fake Hub outage/recovery cycles with completed-day archive jobs;
- repeated fake AI outage/recovery cycles;
- local manual control and command-ID replay idempotency.

The accepted soak run used:

```text
python3 tests/measurements.py --soak-only --bursts 2 --json /tmp/home-soak-final.json
```

It completed with exit status 0 in approximately 13.6 seconds on the host
(recorded soak duration 12.79 s). The run exercised 2 large-batch storage
bursts, 4 BLE churn cycles, 4 remote connector disconnect/reconnect cycles, 3
Hub outage/recovery cycles with completed-day archive jobs, and 3 AI
outage/recovery cycles. Final phase used manual control and idempotent command
replay after all outages.

Measured results:

- Soak duration: 12.79 seconds;
- Physical writes: 26 confirmed (final equals expected 26);
- Queue peaks: observation queue 0, command pending 0, storage queue 0,
  storage queue age 0 over 100 sampled ticks (all bounded, no saturation);
- RSS: 29.17 MiB → 32.30 MiB, peak 32.39 MiB (33,968,128 B); growth 3.13 MiB
  — well under the 192 MiB peak bound and 32 MiB growth bound;
- Engine: 2,234 observations enqueued = 2,234 applied, 0 dropped, 0 gaps
  (785 coalesced, high-water 520); 16 rule evaluations, 5 timers fired;
- Commands: 26 accepted, 0 busy rejections, 0 assumed;
- Storage: 0 dropped requests, 0 durability failures, integrity OK;
- All healthy sources recovered: BLE enrolled and connected (4/4 reports
  matched, 0 callback drops), remote connector reconnected with 4 resyncs,
  Hub archive jobs verified (10 verified, 0 failed), AI recovered to healthy
  state;
- Replication outbox drops occurred during deliberate connector outages and
  were counted (noticed): 264 discarded outbox, 135 queue-full, 0 duplicate
  drops, recovered via 4 resyncs;
- 16 recorded gap cycles (4 BLE, 4 remote-connector, 3 Hub, 3 AI, 2
  storage-burst), all recovered.

## Observed gaps and failures

Workload runs observed no gaps: no dropped observations, command busy
rejections, storage drops or durability failures.

Soak runs intentionally observed and recovered from:

- BLE adapter blocked/absent and BlueZ restart gaps, with source recovery
  verified before continuing;
- remote connector disconnects and reconnect attempts with resync on reconnect;
- Hub 503 outage with sealed archive jobs retained for retry and later
  verification;
- AI health outage with worker backoff and later recovery to healthy state.

All observed gaps were recovered. No unnoticed loss, duplicate physical
dispatch, unbounded growth, or unrecovered healthy sources were observed in
the final soak run.

## Board measurements (VENTUNO Q, AArch64)

A board pass on `ventuno-01` (Ubuntu 24.04.5, kernel `6.8.0-1089-qcom`
aarch64, Zig 0.17.1, Rust 1.100.1, Bun 1.5.0) ran
`python3 tests/measurements.py --cycles 10 --workload-only` with all six
workloads passing. The automatic backend selected `linux_io_uring` with fallback
reason `none`; the forced fallback workload matched effects and event sequence.
Peak RSS was about 11.5 MiB (empty baseline) and 12.6 MiB (prefilled baseline);
startup-to-ready was approximately 0.28–0.70 s. Board `fsync` measured ~5.4 ms
p50. `python3 tests/restore_drill.py` passed on the board.

A controlled board micro-benchmark (8 s direct toggle commands) improved from
163 commands (avg 46.46 ms, p50 46.27 ms; 3.75 s task-clock) before the Wave 2
optimizations, through 226 commands after storage/AI changes, to 231 commands
on the final event-loop run (avg 32.15 ms, p50 31.68 ms; 2.30 s task-clock; an
earlier Wave 2 run measured 246 commands at avg 29.81 ms): roughly +42–51%
throughput, −31–36% average command latency and a ~39% task-clock reduction
versus baseline, with WAL and `synchronous=FULL` unchanged. Perf moved the
dominant cost from repeated SQLite prepare/constraint compilation to
`sqlite3VdbeExec`. `home-http local` `/healthz` baseline measured 1,379
keep-alive requests in 6 s (~4.34 ms avg) on the board.

The board originally exposed a harness issue: Python 3.12/sqlite3 3.45.1
read-write connections removed the running daemon's SQLite 3.55 `-wal`/`-shm`
files on close. The Python test harness now opens live database reads through
read-only URI connections and keeps writable connections only when `homed` is
stopped; the board workloads pass with that fix.

Remaining hardware gaps: systemd unit installation/hardening, physical
power-loss/storage-exhaustion behavior, the physical Hue pairing/control flow,
a physical BLE battery peripheral, Somfy/Daikin devices, NPU/GenieX acceptance
and real HF Bucket/Xet export were not verified on the board. See
[hardware-matrix.md](hardware-matrix.md).

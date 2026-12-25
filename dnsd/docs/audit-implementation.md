# dnsd audit implementation and verification

This note records the consolidated dnsd RFC/security/robustness/performance audit implementation (base `d5bdd86bbbcf6ce903cf348a1a8f03a06ef47f9d`, final reviewed revision `b08e2d6ebd5cd2f9fcacc84654fbd67cb088a487`).

## Implemented

- **Wire and upstream validation:** bounded/relocatable RDATA decoding, extended RCODE/EDNS validation, BADVERS handling, effective/negative TTL helpers, shared LAN guard for upstream destinations, peer/family/question/transaction validation, Age preserved once, bounded physical attempts and cancellation/deadline propagation.
- **Legacy opaque RDATA:** responses containing opaque compressible-name RDATA that is not fully decoded/relocated (RP, AFSDB, RT, NSAP-PTR, SIG, PX, NXT, NAPTR; compressed KX) are delivered from the original wire with client header/case/TTL/OPT adjustments and are never re-encoded or cached. `ValidatedResponse.encodeCacheable` rejects them with `error.UncacheableResponse`. Ordinary opaque data (e.g. type 0xff00) remains relocatable.
- **Cache/coalescing:** route-namespace and generation-scoped keys, proven answer/SOA admission, stable alias borrowing, Age/negative TTL caps, prefetch reserve/cooldown, waiterless refresh handling, exhausted-timeout 5 s suppression, bounded probe counters.
- **Routes/config:** transactional config compilation and rollback, exact named primary/backup authorization, attempt-time route rechecks, staged withdrawal and alias consistency, generation-local namespaces.
- **Service/runtime:** full RCODE/EDNS handling, ordered lease admission and slot reuse, proxy/view helpers, HOME overlay checked view attribution, bounded PTR retry/dedupe/cancellation, BOOT-time deadlines, per-job cancellation/interrupts, secure exclusive asynchronous UDP pool with validated completions, ambiguous-write fail-closed behavior and submission accounting.
- **Listener validation:** explicit-unicast rules shared by config parsing and `RuntimeState.create`; global-unicast IPv4/IPv6 listeners are accepted while unspecified, multicast and broadcast addresses are rejected. The LAN predicate remains on upstream destinations.
- **Gate tooling/tests:** exact per-case bindings, reused receiver artifact, receiver TCP backpressure and async UDP fixtures, offline CA/SAN DoT/H2 fixtures, and focused wire/routes/cache/stats/upstream/HOME integration tests.

## Verification

Final reviewed revision `b08e2d6ebd5cd2f9fcacc84654fbd67cb088a487`:

- `~/.zig/latest/zig build test gate-check test-integration test-security fuzz-smoke test-recovery test-home test-deploy --summary all` — **PASS** (Debug: 114/114 steps; dnsd G1–G4 all PASS: 254/139/106/150 Zig tests and 38/31/10/22 bound cases).
- `~/.zig/latest/zig build -Doptimize=ReleaseSafe test gate-check test-integration test-security fuzz-smoke test-recovery test-home test-deploy --summary all` — **PASS** (ReleaseSafe: 114/114 steps).
- Two independent final reviews (DeepSeek-1214 and Kimi-K3.1) approved revision `b08e2d6ebd5cd2f9fcacc84654fbd67cb088a487` after fixing the listener LAN-guard blocker (`a6fad65186`) and the legacy opaque RDATA relocation/cache blocker (`b08e2d6ebd`).

## DNS performance findings (audit PERF-01/02/03, NET-05, F24/G6)

Implemented in `49438ff448` (base `638b3a7e7b`, independent DeepSeek-1214 +
Kimi-K3.1 PASS; packet `96fc7e5b...`):

- **PERF-01 indexed negative cuts + O(1) allocation/eviction:** `cache.zig`
  keeps context-aware ancestor hash buckets with longest-live selection and
  lazy expiry; added `negativeCutCount()`/`expiryProbeCount()`, a two-level
  bitmap free-slot allocator, intrusive answer/failure LRUs and resumable
  deadline-gated expiry scans; cut unlinking is constant-time. Oracle tests at
  16/256/16,384 slots cover full capacity, expiry, replacement and wraparound.
- **PERF-02 ownership and copies:** `ResponseMode`/`response_capacity` lets
  runtime UDP/stream exchanges pass an empty caller buffer and use their own
  capacity; fresh sanitized replies use a TTL-position patch fast path with the
  existing renderer as fallback (mixed case, EDNS, cuts, truncation remain on
  the fallback path); `advanceStatsWindowIfDue` flushes worker batches/window
  metadata without allocating/sorting an unused snapshot.
- **NET-05 completion wake / nearest deadline:** worker completion queues signal
  a nonblocking pipe on empty-to-nonempty transitions; the receiver keeps a
  borrowed `home_io` read armed, drains before rearming (lost-wakeup-safe), and
  polls to the nearest service/UDP/TCP-state/stats deadline instead of fixed
  2 ms/100 ms polling. Signal shutdown wakes the receiver; worker descriptors
  outlive joins.
- **PERF-03 encrypted connection telemetry:** `upstream.zig` records optional
  per-attempt setup/exchange ns, fresh stream connection count and a bounded
  16-entry attempt history (no addresses, queries, secrets or absolute clock);
  pre-send/DoQ failures emit none. Authenticated pooling remains deferred until
  identity, cancellation, demultiplexing and resource budgets are designed.
- **F24/G6 benchmark:** `bench.zig` adds 12 deterministic negative-cut cases at
  16/256/16,384 entries with zero/one-live/one-expired/many cuts, probe/cut/
  allocation/copy counters and JSONL samples, preserving the original eight
  cases and host BLOCKED semantics. Host runs show zero correctness failures,
  label-depth-bounded probes (`max_cut_probes` 4-8; zero cuts = 0 probes) and
  zero warm allocations/copies. The same ReleaseFast bench was also built and
  run on Ventuno (20 PASS cases, 12,800 samples, zero correctness failures),
  but G6 remains BLOCKED because `/proc/device-tree/model` reports the SoC
  addons name without identifying a verified Ventuno target; target hardware
  authentication and live UDP/TCP/TLS/soak evidence remain missing.
- **Verification:** Debug and ReleaseSafe combined dnsd gates green
  (`114/114` steps; `18/18` tests), bench build 20 PASS cases, bench inline tests
  `2/2`, original-case baseline comparison without regression or correctness
  changes. Host timings are noisy; no target/live-network performance claim is
  made.

## Residual risks and boundaries

- Opaque legacy compressible-name responses conservatively bypass caching even when a particular response uses literal names; their RDATA is not newly decoded.
- The no-interface-mask LAN predicate conservatively rejects IPv4 addresses ending in `.255`.
- PTR feed reordering under slot reuse can reject delayed evidence until the predecessor expires; bounded view/token history fails closed on reassignment/exhaustion.
- Runtime DoQ remains explicitly unsupported; UDP/TCP/DoT/DoH are the supported transports.
- Automated tests use deterministic transports/fake clocks; real-network/Ventuno deployment checks remain separate operational verification.

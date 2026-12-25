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

## Residual risks and boundaries

- Opaque legacy compressible-name responses conservatively bypass caching even when a particular response uses literal names; their RDATA is not newly decoded.
- The no-interface-mask LAN predicate conservatively rejects IPv4 addresses ending in `.255`.
- PTR feed reordering under slot reuse can reject delayed evidence until the predecessor expires; bounded view/token history fails closed on reassignment/exhaustion.
- Runtime DoQ remains explicitly unsupported; UDP/TCP/DoT/DoH are the supported transports.
- Automated tests use deterministic transports/fake clocks; real-network/Ventuno deployment checks remain separate operational verification.

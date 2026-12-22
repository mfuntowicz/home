# Home — agent guidelines

Before starting any work in this repository, read and follow the project guidelines in this file ([AGENTS.md](./AGENTS.md)).

Read the [implementation specification](./tasks/v1.md) before changing behavior. If a checked-in copy exists, use the same revision. Keep these instructions and the implementation in English. Target the Arduino VENTUNO Q running Ubuntu on AArch64. Development and automated tests must work without real devices.

Project name is "home" - do not use crates/ to put every Rust crates, just put them at the root project folder `<PROJECT>/<crate1>`, same behavior for Zig, leverage Rust workspace & build.zig to map.
Use Rust edition 2024, resolver = 3, MRSV = 1.100, zig minimum 0.17, located in ~/.zig/latest/zig

Do not commit/push your thinking, harness, experiments, validations stuff.

## Decision order

1. **Correctness.** Define the expected state, physical effect, failure behavior and recovery path.
2. **Security.** Verify authority, minimize access and fail closed.
3. **Performance.** Measure before optimizing. Prefer the smallest design that meets the measured need.

Reliability is a release condition. Silent loss, duplicated effects, unreliable restart and unbounded resource growth are correctness failures.

## Tests come first, every time

- Before production code, add and run a test. For a feature, observe the expected failure. For a bug, reproduce it. For a refactor, protect existing behavior with passing characterization tests. For optimization, establish equivalence and record a baseline first.
- Cover the ordinary path and the relevant denial, malformed input, timeout or recovery path. Use a fake clock and deterministic transports. Build hardware fixtures before writing the driver. Never touch, reset, pair or actuate real equipment in unattended tests.
- Make the smallest change that passes. Refactor while green. Never disable checks to obtain a pass. Report the first test and result, final commands and results, remaining risks and unverified hardware.

## Keep the architecture small

- Zig `homed` owns device identity, discovery, integrations, policy, control, rules, SQLite and archive preparation. Serialize state mutations. Bound work and isolate blocking calls. Keep the system operational without AI, the Space or the Internet.
- Rust owns HTTP, TLS and authenticated transport. Reuse one Svelte 5 build locally and remotely. Keep privileged local and constrained remote handlers under distinct OS identities. No new service, wire format, broker, database or dynamic plugin mechanism without a demonstrated requirement.
- Rust MSRV **1.100.0**, Zig minimum **0.17.0**. Test both floors and pinned production builds. Use the latest stable Axum at resolution, lock it, and require AWS-LC through `rustls` for Rust TLS. Minimize dependencies and features. Inspect the resolved graph. Never implement custom cryptography to save dependencies.
- Use `io_uring` for applicable Zig Linux I/O through the shared backend. Probe capabilities, test fallback and retain buffers through final completion. Never force it inside library-managed I/O or replay ambiguous writes. Use `comptime` for manifest checks, descriptors and static dispatch. Keep policy, device inventory and addresses dynamic.

## Adding an integration

1. Put fixtures and tests under `src/integrations/<id>/` first. Add `root.zig` with a manifest and minimal driver hooks. Rebuild `homed`. Never edit a global driver list.
2. Reuse mDNS, SSDP, **BLE in v1** or manual setup. Use the shared BlueZ scanner and GATT service. Validate advertisements locally. A name, IP, RSSI or rotating address does not establish identity. Discovery proposes, the local owner pairs.
3. Use the shared typed capabilities, inventory and observation sinks. No SQL, frontend, HTTP or per-device event loop in a driver. A second device requires no rebuild. Add shared types only for genuinely new semantics.
4. Test duplicates, malformed reports, changed endpoints, reconnect, removal and denied writes. Preserve aliases, history and existing Apple Home pairings. Report a precise hardware support matrix.

## Protect the home

- All physical commands pass through local policy, including AI proposals. Persist intent before dispatch. Check actor, grant, device, value, revision, deadline and idempotency. Distinguish reported, desired, pending, assumed and unknown. Reconcile after outages. Never blindly replay effects.
- Only the board initiates remote WSS. No inbound WAN listener, generic tunnel or remote administration. A Space login alone cannot authorize physical writes. Limit board-issued control grants to locally approved actions. Preserve HVAC protections and reject incompatible multi-split modes.
- Use scoped secrets, separate service permissions and verified TLS. Never log credentials, personal identifiers, raw packets, prompts or household activity in diagnostics. Fail closed if policy, trust, time or durability prerequisites are missing.

## Reliability and observability

- Keep RAM state reconstructible from SQLite WAL and fresh device observations. Test power loss and storage exhaustion. Prioritize command and audit integrity over telemetry.
- Use Rust `tracing` and lightweight Zig spans with shared trace context. Bound queues, count drops and redact before export. A private HF operations Dataset is optional and disabled by default.
- HF Buckets have **no automatic expiry**. Local cleanup never deletes remote objects. Verify receipts and test interrupted uploads. Keep private backups encrypted and separate from readable analytics.
- Run `zig build test`, `zig build -Doptimize=ReleaseSafe`, `cargo test --workspace --locked`, UI checks and affected integration tests. Review `cargo tree -e features` and `cargo tree -d` on dependency changes. Use target measurements for performance claims. Label simulations, hardware results and skipped checks separately.

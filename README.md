# Home

A single-owner home controller for the Arduino VENTUNO Q (Ubuntu on AArch64).
The board owns device identity, discovery, integrations, policy, timers,
credentials and physical execution. Rust serves the local dashboard and an
outbound-only connector to a private Hugging Face Space. One static Svelte 5
build is used locally and remotely. The system stays fully operational without
AI, the Space or the Internet.

> **Status of evidence.** Earlier simulation evidence was produced on the WSL2
> x86_64 development host with deterministic simulators. A validation pass on an
> Arduino VENTUNO Q (Ubuntu AArch64) verified the AArch64 builds/tests, io_uring
> probe, measurement/restore runs, real Hue mDNS discovery + TLS identity
> transport and Hue re-discovery of the reconnected bridge, real BlueZ
> discovery, a read-only Shelly Pro EM 50 driver boot (mDNS discovery,
> two-channel signed power and energy observations over local HTTP port 80, no
> writes), and AWS-LC-only DTLS 1.2 self-signed-certificate handshakes with the
> real Samsung dryer and washer plus authenticated `/oic/d` and `/oic/sec/acl`
> reads (no writes), including the repo's AArch64 `home-http transport` v2
> service. Physical Hue button pairing/actuation, a physical BLE battery
> peripheral, Somfy/Daikin hardware, Shelly authentication/HTTPS/Pro3EM/role
> mapping, full SmartThings driver hardware actuation, UniFi Network and
> Protect hardware, NPU/GenieX and real HF Bucket export remain unverified. See
> [docs/hardware-matrix.md](docs/hardware-matrix.md) for the board evidence and
> exact unverified items.

## Architecture

| Component | Language | Responsibility |
|---|---|---|
| `homed` | Zig | Compiled drivers, discovery (mDNS/SSDP/BlueZ BLE), single state owner, local policy, rules, timers, history, SQLite WAL storage, cold-archive sealing, scoped secret store, Unix-socket IPC. The only component that talks to devices. |
| `home-http local` | Rust | Axum/Tokio HTTPS dashboard, WebAuthn owner authentication, static Svelte assets, owner API and SSE live events. Binds loopback only. |
| `home-http connect` | Rust | Separate OS identity, same binary. Outbound WSS to exactly one private Space over port 443, filtered replica, constrained command relay. Never binds an inbound listener. |
| `home-http space` | Rust | Private Docker Space. HF OIDC login, disposable in-memory replica, command relay at `/v1/connect`. Cannot read board credentials or reach the house network. |
| `home-http transport` | Rust | Dedicated outbound HTTP/TLS and SmartThings CoAP/DTLS transport service for `homed` device drivers over a peer-UID-checked Unix socket. Binds no TCP listener; enforces destination/TLS identity policy. |
| UI | Svelte 5 / SvelteKit | One static build (`ui/build`) served by both Rust modes. |
| Protocol | JSON v1 | `protocol/v1/` schemas and shared valid/invalid fixtures, normative for Zig, Rust and TypeScript. |
| Storage | SQLite 3.55.0 | Vendored (`vendor/sqlite/`), WAL, `foreign_keys=ON`, `synchronous=FULL`, single writer thread. |

Drivers live in `src/integrations/<id>/` and are discovered by directory
membership at build time — no global registry file is edited to add a device.
Release drivers are `hue`, `somfy`, `daikin`, `shelly`, `battery`,
`smartthings`, `unifi_network` and `unifi_protect`. The `sample` driver under
`tests/fixtures/integrations/` is a test fixture kept out of production builds. See
[docs/add-a-driver.md](docs/add-a-driver.md).

Deterministic simulators/fakes for Hue (CLIP v2), Somfy TaHoma, Daikin,
SmartThings (`src/integrations/smartthings/fixtures.zig`), Shelly, UniFi
Network and Protect, and a file-driven BlueZ adapter make every test runnable
without devices or network.
Host performance and soak numbers are recorded separately in
`docs/measurements.md`.

**UniFi is read-only and tested with synthetic data only.** Use
[local manual setup](docs/configuration.md#unifi-network-and-protect) with a
separate API key per application and a pinned HTTPS certificate. The dashboard
shows network health, client counts, ports, camera state and polled events;
Protect does not fetch video or camera images. The remote UI gets neither
inventory nor updates by default. Network (`network_identifiers`) and Protect
(`occupancy`) require separate projection opt-ins. Neither permits control.

## Toolchains (pinned)

| Tool | Version | Notes |
|---|---|---|
| Zig | 0.17.1 | `~/.zig/latest/zig`; minimum `0.17.0` from `build.zig.zon`. Not on `PATH`; call it explicitly. |
| Rust | 1.100.0 | `rust-toolchain.toml` pins channel `1.100.0`; workspace MSRV `1.100`, resolver 3, edition 2024. `Cargo.lock` is committed. |
| bun | 1.5.0 | `ui/package.json` declares `packageManager: bun@1.5.0`; all UI scripts force the Bun runtime. |
| python3 | 3.15.3 | Stage exit scripts and the restore drill; `jsonschema` is required for the Rust fixture-validation dev tests. |
| SQLite | 3.55.0 | Vendored amalgamation in `vendor/sqlite/` (source ID `2026-12-07 14:18:39 c63252be…`). SHA-256: `sqlite3.c` `d16663a4682aed21b2e595c68d94758b94c1efba655636093cf18f12b4c1df5a`, `sqlite3.h` `40f64c4288bb9ec835d5f8926bfcbb610e715af625d4041a4d82beaaa3945ed6`. |

Rust HTTPS/WSS/OIDC TLS uses only `rustls` with `aws-lc-rs`; no OpenSSL or other TLS backend is enabled. SmartThings CoAP/DTLS uses the AWS-LC `aws-lc-sys` `ssl` (DTLS 1.2) API directly, with OCF root server verification and a self-signed client certificate. Building that feature requires bindgen/build libclang and a C++ compiler: on Ventuno set `CC=/usr/bin/gcc CXX=/usr/bin/clang++-20` and `LIBCLANG_PATH` to a directory containing `libclang.so` (the workspace links `libstdc++` via `rust/home-http/build.rs`).

## Quick start

```sh
# Zig is pinned outside PATH.
export ZIG=~/.zig/latest/zig

# 1. Build the board daemon (zig-out/bin/homed).
"$ZIG" build

# 2. Build the single UI artifact (ui/build).
cd ui && bun install --frozen-lockfile && bun run build && cd ..

# 3. Boot homed with the deterministic simulator (no devices, no network).
./zig-out/bin/homed --help   # full option reference
```

A minimal simulated boot needs a config array, a 0600 secret file, a
simulator-state file and a clock file; see
[docs/configuration.md](docs/configuration.md) for every flag and the exact JSON
shapes, and the stage exit scripts for working end-to-end examples.

For [local LFM3-Omni chat](docs/configuration.md#local-lfm3-chat), run
`./zig-out/bin/homed agent` on Ventuno with the pinned model files and Hexagon
library installed, or `./zig-out/bin/homed agent --cpu` on a CPU-only host.
No daemon or model server is needed.

## Reproducible build and test commands

All commands below were run on the development host described below. They are
offline and deterministic; they never touch real equipment.

```sh
ZIG=~/.zig/latest/zig

# Zig: unit, contract, integration and compile-fail tests (always green).
"$ZIG" build
"$ZIG" build test
"$ZIG" build -Doptimize=ReleaseSafe

# Rust: workspace tests with the locked graph.
cargo test --workspace --locked

# UI: check, test and the static build.
cd ui && bun install --frozen-lockfile && bun run check && bun run test && bun run build && cd ..

# Stage exit tests (tasks/v1.md §12), each exits 0.
python3 tests/stage1_exit.py
python3 tests/stage2_exit.py
python3 tests/stage2b_exit.py
python3 tests/stage3_exit.py
python3 tests/stage4_exit.py
python3 tests/stage5_exit.py
python3 tests/stage6_exit.py

# Restore drill: backup -> clean restore -> honest corrupt/missing failures.
python3 tests/restore_drill.py

# Host measurement/soak report (see docs/measurements.md).
python3 tests/measurements.py
```

Dependency-graph review after dependency changes: `cargo tree -e features` and
`cargo tree -d`.

## Tested host and target image

- **Development/test host (where everything above ran):** WSL2 x86_64, kernel
  `6.18.58.1-microsoft-standard-WSL2`, Fedora Linux 45 (WSL), Python 3.15.3,
  Zig 0.17.1, Rust 1.100.0, bun 1.5.0. The host is a simulation environment;
  no board hardware is attached.
- **Production target:** Arduino VENTUNO Q, Ubuntu on AArch64. Board
  validation covered AArch64 builds/tests, the io_uring probe,
  measurement/restore runs, real Hue/BlueZ discovery, Hue re-discovery and a
  read-only Shelly Pro EM 50 driver boot; physical pairing/actuation,
  Somfy/Daikin and UniFi hardware, NPU/GenieX, systemd hardening and real HF
  Bucket export remain unverified. See
  [docs/hardware-matrix.md](docs/hardware-matrix.md).

## Documentation

- [docs/add-a-driver.md](docs/add-a-driver.md) — driver contract, fixtures and walkthrough.
- [docs/configuration.md](docs/configuration.md) — config, rules, secrets and simulator flags.
- [docs/auth-and-recovery.md](docs/auth-and-recovery.md) — enrollment, passkeys, recovery, remote grants.
- [docs/space.md](docs/space.md) — private Hugging Face Space deployment.
- [docs/systemd.md](docs/systemd.md) — hardened systemd deployment on the board.
- [docs/security.md](docs/security.md) — security model and residual risk.
- [docs/backup-restore.md](docs/backup-restore.md) — backup/restore and the age/rage helper contract.
- [docs/restore-drill.md](docs/restore-drill.md) — the automated restore drill and its results.
- [docs/hardware-matrix.md](docs/hardware-matrix.md) — hardware validation matrix and gates.
- `docs/measurements.md` — host measurements and soak report (companion deliverable).
- [protocol/v1/README.md](protocol/v1/README.md) — wire contract, schemas and fixtures.
- [ui/README.md](ui/README.md) — UI build, views and network boundary.
- [tasks/v1.md](tasks/v1.md) — implementation specification.

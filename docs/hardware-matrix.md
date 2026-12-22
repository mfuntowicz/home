# Hardware validation matrix

This matrix separates **simulated/offline-verified** evidence (produced on the
WSL2 x86_64 development host with deterministic simulators) from **board
hardware** evidence (Arduino VENTUNO Q, Ubuntu on AArch64).

> **No board hardware was verified in this environment.** There was no VENTUNO Q,
> BlueZ adapter, Hue bridge, Somfy gateway, Daikin unit, HF account, NPU/GenieX
> or Internet access at test time. Every row below is simulation/offline evidence
> unless explicitly marked board-verified, and none is board-verified. Hardware
> results must be recorded separately from simulator results (tasks/v1.md §12).

## Per-integration matrix

| Integration | Simulated/offline evidence (this repo) | Simulated model / firmware | Board hardware gate (§5.5) | Unverified |
|---|---|---|---|---|
| **Hue** | `tests/stage2_exit.py`: duplicate/multiple announcements + scan cooldown, single pairing via physical button, CLIP v2 resource enumeration, event stream, confirmed control with readback, runtime second bulb, same-ID locator spoof rejection, ID retention across an owner-configured IP change and restart. Unit/codec tests in `src/integrations/hue/`. | Deterministic CLIP v2 bridge with lights and motion/light-level/temperature/device-power/button sensors; `*_valid` flags for staleness. | Verify bridge identity, credentials and actual light/sensor capabilities; map service IDs to physical devices. | Real bridge identity/credentials, physical capability mapping, mDNS on the board LAN, CLIP v2 HTTPS trust roots. |
| **BLE battery** | `tests/stage2b_exit.py`: partial advertisements, single candidate, owner-confirmed enrollment, GATT battery read (87), duplicate notifications, malformed GATT/manufacturer payloads, BlueZ restart with resubscribe and fresh data, blocked/absent adapter recovery, revoked permissions fail closed, zero unauthorized writes. Unit tests in `src/integrations/battery/`. | File-driven simulated BlueZ adapter (`--simulate-bluez`) with Battery Service `0x180F` / characteristic `0x2A19` and manufacturer records. | Verify adapter, permissions, actual service, characteristic flags and reconnect on the VENTUNO Q. | Real adapter presence/permissions, actual service/characteristic flags, bonding, reconnect on hardware, RSSI/address rotation behavior. |
| **Somfy** | `tests/stage4_exit.py`: developer-mode gateway discovery, token form, listener registration/renewal/expiry, fetch rate limit (≤1/s), feedback-cover confirmed position, RTS cover never implies confirmed position, timeout-after-write uncertain (no replay), denied write rejected with zero writes. Unit tests in `src/integrations/somfy/`. | Deterministic TaHoma developer-mode gateway with feedback-capable and RTS-no-feedback covers, queued events, write/rate counters, injectable faults. | Check gateway model and developer mode; use feedback when available; RTS commands never imply confirmed position. | Real gateway model/developer mode, TaHoma token handling, event listener lifetime on hardware. |
| **Daikin** | `tests/stage4_exit.py`: Heat/Off/target-temperature separation, tenths-of-°C units, setpoint bound enforcement, one-click Heat with last approved setpoint, combined write preserving unrelated fields, Cool rejection, lockout respected, conflicting multi-split group mode rejected with room identified, timeout-after-write uncertain, cloud-only model requires local consent and is reported Internet-dependent, unverified group mapping leaves mode unverified (zero writes). Unit tests in `src/integrations/daikin/`. | Deterministic reversible unit with model/firmware/controller/outdoor-group metadata, target bounds, measured temperature, active heating, lockout/protective state, separate ONECTA cloud endpoints. | Record model, firmware, controller and outdoor-unit grouping; validate heat, off, setpoint and readback; mark cloud-only models Internet-dependent. | Real model/firmware/controller, outdoor grouping, manufacturer protections, ONECTA cloud dependency on hardware. |
| **Apple Home preservation** | Design-level constraint only: no code imports, resets, re-pairs or exposes the same physical device twice; existing pairings are preserved. There is **no Apple Home integration code or test** in this repository (only `node_modules` noise references the term). | None. | Do not import an existing Apple Home automatically, reset accessories or expose the same physical device twice. | All of it: no Apple Home/HomeKit interaction is implemented or verified here. |

## Hardware gates (tasks/v1.md §5.5)

| Driver | Initial scope | Hardware gate |
|---|---|---|
| BLE | BlueZ discovery, manufacturer data decoding, GATT battery read and optional notifications. | Verify adapter, permissions, actual service, characteristic flags and reconnect on the VENTUNO Q. |
| Hue | Browse `_hue._tcp.local.`, pair by bridge button, local CLIP v2 HTTPS, enumerate resources, consume event stream and resync on gaps. | Verify bridge identity, credentials and actual light/sensor capabilities. Map service IDs to physical devices. |
| Somfy | Discover `_kizboxdev._tcp.local.`, TaHoma developer token, fetch setup, register event listener and fetch at most once per second. Renew expired listeners and reconcile. | Check gateway model and developer mode. Use feedback when available. RTS commands never imply confirmed position. |
| Daikin | Simulated reversible unit first; documented discovery or manual setup for the verified adapter. Prefer LAN. ONECTA separately with local consent. | Record model, firmware, controller and outdoor-unit grouping. Validate heat, off, setpoint and readback. Mark cloud-only models Internet-dependent. |
| Apple Home | Preserve current pairings and observe external changes through vendor bridges. | Do not import an existing Apple Home automatically, reset accessories or expose the same physical device twice. |

## NPU / GenieX gate (§11)

The local inference adapter requests the `geniex_npu` backend (supervised,
loopback-only GenieX process on the Hexagon NPU) and records the requested and
actual backend, accelerator placement, time to first token, RSS and queue
statistics. `native_npu_accepted` is only true when hardware evidence reports an
NPU accelerator with a GenieX/Hexagon backend; **CPU execution or the simulated
fake backend can never satisfy the native NPU acceptance test** (the adapter
classifies `cpu_fallback`/fake as `cpu_execution`/`unavailable`).

**Unverified:** no NPU, GenieX runtime or `llama.cpp` Hexagon backend was
available. The offline fake (`--ai-sim-fake`) exercises explanation/propose/draft
flow and queue bounds only. The real HF Bucket/Xet and NPU acceptance gates remain
open.

## Real HF Bucket / Xet deployment gap (§10)

**Production archive uploads are not implemented in this build.** The Zig
archive uploader has no verified production TLS transport. `homed` rejects
`--archive-hub-endpoint` at startup, including with a configured CA. Local
sealing and the loopback test transport do not establish HTTPS compatibility
with the Hub. This gap is separate from Rust HTTPS and WSS.

`tests/stage6_exit.py` uses a **loopback fake Hub**, not the HF client or a
real Bucket. It checks token renewal after a 401, a partial chunk PUT returning
503 with `x-received-offset`, and a retry of the remaining bytes at that offset.
With stat checksums omitted, it requires successful object GETs and compares
every committed data part with the local spool bytes and SHA-256 digest.
It checks that a manifest is committed last. Advancing the simulated clock ten
years must purge an old local rule decision while retaining the original archive
jobs, records and published objects, with zero DELETE requests to the live fake.

The dataset checks cover a local JSONL projection (schema and row count) under
simulated private-account eligibility and a verified opt-in operations job.
They do not run hosted SQL or establish provider retention guarantees.

**Unverified:** no real HF account, Bucket or Xet endpoint was reachable. CAS
upload alone does not publish an object; a real round trip with the official HF
client as an independent reader, Bucket path registration, quota/cost reporting
and Data Studio query validation remain open. The default remote export is off.

## AArch64 production build gap (§2)

All builds and tests in this repository ran on x86_64. The production target is
Arduino VENTUNO Q (Ubuntu on AArch64).

**Unverified:** the AArch64 production build (`zig build` and
`cargo build --release` for aarch64), io_uring behavior under production service
restrictions on the target kernel, BlueZ D-Bus behavior on the board, and any
latency/hardware-compatibility claim. Both toolchain floors (Zig 0.17.0, Rust
1.100.0) and the pinned production toolchains must be tested on the target,
including an AArch64 Linux build, before hardware-dependent features are enabled.

## §12 delivery checklist (confirmed on the development host)

- No Internet-facing listener (board IPC is Unix sockets only; local HTTP binds
  loopback; connector is outbound-only).
- No remote setup endpoint (discovery/pairing/setup/instance administration are
  local-owner routes; the Space router omits them).
- No committed credentials (examples use `REPLACE` placeholders; tests assert
  fixture credentials never reach SQLite, logs or backups).
- No sensitive log lines (secret values, raw BLE addresses, household activity,
  prompts and tokens are redacted; asserted by the drill and stage tests).

See [security.md](security.md) for the full hardening checklist and residual risk.

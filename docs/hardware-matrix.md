# Hardware validation matrix

This matrix separates **simulated/offline-verified** evidence (produced on the
WSL2 x86_64 development host with deterministic simulators) from **board
hardware** evidence (Arduino VENTUNO Q, Ubuntu on AArch64).

> **Board hardware was available for the validation recorded below.** The board
> was an Arduino VENTUNO Q (`ventuno-01`, Ubuntu 24.04.5, kernel
> `6.8.0-1089-qcom` aarch64). Real-network probing observed a Hue bridge, a
> BlueZ adapter, a Shelly Pro EM 50 energy meter and a Samsung dryer and washer
> answering authenticated OCF DTLS on UDP 49154, and a UniFi UDM Pro.
> No Somfy gateway, Daikin unit, Apple device, NPU/GenieX runtime, HF
> account/Bucket or physical BLE battery peripheral was available.
> Items not explicitly marked **Board verified** remain simulation/offline
> evidence or unverified. Hardware results are kept separate from simulator
> results (tasks/v1.md §12).

## Per-integration matrix

| Integration | Simulated/offline evidence (this repo) | Simulated model / firmware | Board hardware gate (§5.5) | Unverified |
|---|---|---|---|---|
| **Hue** | `tests/stage2_exit.py`: duplicate/multiple announcements + scan cooldown, single pairing via physical button, CLIP v2 resource enumeration, event stream, confirmed control with readback, runtime second bulb, same-ID locator spoof rejection, ID retention across an owner-configured IP change and restart. Unit/codec tests in `src/integrations/hue/`. | Deterministic CLIP v2 bridge with lights and motion/light-level/temperature/device-power/button sensors; `*_valid` flags for staleness. | **Board verified (partial):** production mDNS/SSDP socket backend discovered the real bridge (`modelid=BSB002`, bridge ID `ecb5fafffea3102f`) and produced a Hue candidate with private IPv4, ULA IPv6 and scoped link-local addresses (private IPv4/ULA ranked before link-local). Rust transport service (`home-http transport`) completed TLS to the bridge over both private IPv4 and ULA, verified the leaf certificate identity (`CN=ecb5fafffea3102f`) and returned `verified_peer_id=ecb5fafffea3102f`; unauthenticated `GET /clip/v2/resource` returned the expected HTTP 403, a wrong external ID was rejected `unauthorized`, and cloud metadata destinations were rejected. On 2026-12-22, after bridge reconnection, mDNS auto-discovery returned the bridge at `192.168.0.44` (`bridgeid=ecb5fafffea3102f`, `modelid=BSB002`, SRV port 443); HTTPS `GET /api/0/config` returned Hue Bridge model `BSB002`, API `1.78.0` and software `1978753000`. Re-discovery only; no pairing or actuation was performed. | Link-button pairing/app key storage, physical light/sensor capability mapping, real event-stream consumption/readback and physical control were **not** performed (owner button/UI interaction required). |
| **BLE battery** | `tests/stage2b_exit.py`: partial advertisements, single candidate, owner-confirmed enrollment, GATT battery read (87), duplicate notifications, malformed GATT/manufacturer payloads, BlueZ restart with resubscribe and fresh data, blocked/absent adapter recovery, revoked permissions fail closed, zero unauthorized writes. Unit tests in `src/integrations/battery/`. | File-driven simulated BlueZ adapter (`--simulate-bluez`) with Battery Service `0x180F` / characteristic `0x2A19` and manufacturer records. | **Board verified (partial):** real BlueZ system D-Bus authentication, Hello, AddMatch rules, GetManagedObjects parsing (fixed against a real BlueZ reply), adapter `hci0` discovery and advertisement tracking worked (`bus_connects=1`, `bus_disconnects=0`, `scanning=true`, 22 tracked devices, 24 unmatched manufacturer reports observed). | No matching Battery Service peripheral was identified; physical enrollment, GATT read/notify, bonding, reconnect/address rotation and characteristic flags remain unverified on hardware. |
| **Somfy** | `tests/stage4_exit.py`: developer-mode gateway discovery, token form, listener registration/renewal/expiry, fetch rate limit (≤1/s), feedback-cover confirmed position, RTS cover never implies confirmed position, timeout-after-write uncertain (no replay), denied write rejected with zero writes. Unit tests in `src/integrations/somfy/`. | Deterministic TaHoma developer-mode gateway with feedback-capable and RTS-no-feedback covers, queued events, write/rate counters, injectable faults. | No Somfy gateway was observed on the board LAN. Production mDNS/SSDP discovery and Rust TLS transport are wired; Somfy client now binds the gateway TLS peer identity before sending the bearer token, and setup probes skip malformed candidates. | Real gateway model/developer mode, TaHoma token handling, TLS peer certificate behavior, event listener lifetime on hardware. |
| **Daikin** | `tests/stage4_exit.py`: Heat/Off/target-temperature separation, tenths-of-°C units, setpoint bound enforcement, one-click Heat with last approved setpoint, combined write preserving unrelated fields, Cool rejection, lockout respected, conflicting multi-split group mode rejected with room identified, timeout-after-write uncertain, cloud-only model requires local consent and is reported Internet-dependent, unverified group mapping leaves mode unverified (zero writes). Unit tests in `src/integrations/daikin/`. | Deterministic reversible unit with model/firmware/controller/outdoor-group metadata, target bounds, measured temperature, active heating, lockout/protective state, separate ONECTA cloud endpoints. | No Daikin unit was observed on the board LAN. Local-LAN requests are peer-bound to the configured endpoint/port and routed through the Rust transport service; ONECTA remains simulator-only until a host-managed cloud endpoint contract is verified. | Real model/firmware/controller, outdoor grouping, local-LAN protocol, manufacturer protections, ONECTA cloud dependency on hardware. |
| **Shelly** | Unit tests in `src/integrations/shelly/` and runtime setup/refresh tests in `tests/runtime_test.zig`: `_shelly._tcp.local.` Gen2–Gen9 energy-meter identification, explicit local opt-in required for manual and discovered setup, device-identity verification, `auth_en=true` and HTTP 401/403 fail closed, two-channel `em1`/`em1data` enumeration, signed `power_flow` plus `energy`/`energy_returned` confirmed observations, malformed/duplicate/negative-energy/overflow payload rejection, no partial observations on error, and only unauthenticated plain-HTTP GETs on port 80 (no headers, TLS, body or writes). | Deterministic fixtures and in-process fake transport in `src/integrations/shelly/fixtures.zig`: synthetic `shellyproem50-001122334455` (`SPEM-002CEBEU50`, app `ProEM`, gen 2) with two out-of-order `em1`/`em1data` channels, including negative signed power and returned energy, plus malformed/auth-enabled/unsupported/gen-1/overflow variants. | **Board verified (read-only):** mDNS auto-discovery on `ventuno-01` observed the real Shelly Pro EM 50 on `_shelly._tcp.local.` (`gen=2`, `app=ProEM`, `ver=2.2.0`, port 80), and a read-only driver boot using the production Rust `home-http transport` service and `homed` with a persisted explicit local-opt-in config verified `Shelly.GetDeviceInfo` (`id shellyproem50-08f9e0e78ee4`, `model SPEM-002CEBEU50`, `auth_en=false`). `em1:0` and `em1:1` were enumerated with `power_flow`, `energy` and `energy_returned` and persisted confirmed observations (channel 0 reported negative and positive signed power with forward and returned energy; channel 1 reported positive power with forward and small returned energy). All requests were unauthenticated plain-HTTP GETs on port 80 with no headers, TLS or writes; `homed`/transport logs were clean. | No Pro3EM `EM`/`EMData` channel support; no authenticated Shelly (`auth_en=true` fails closed); no HTTPS/TLS or Shelly cloud; no channel role derivation — `power_flow` is signed net active power, `energy`/`energy_returned` are cumulative forward/exported energy, and solar/grid/consumption/reselling roles are not auto-assigned (real role mapping depends on CT wiring). |
| **SmartThings** | `src/integrations/smartthings/` embedded tests (`release_smartthings_tests`): self-signed certificate minting and combined-PEM split, scripted DTLS/CoAP sessions, bounded definite and indefinite CBOR collections, duplicate identity rejection, `/device/0` plus per-leaf fallback, Block2 transfer continuity and limits, setup and identity recheck, read-only capabilities, guarded writes with zero sends when denied, timeout-after-write uncertainty without replay and idempotent deinit. Rust `transport_dtls` tests cover strict v2 IPC, loopback AWS-LC DTLS 1.2 interop, OCF root verification, session limits and event ordering; `runtime_test` covers v2 framing and SmartThings setup destination policy. | Sanitized Samsung capture shapes (AirDresser TP2-like with power/sanitize; washer-like with power flag false) and scripted DtlsTransport/CoAP fake. | **Board verified (read-only):** The dryer and washer completed AWS-LC DTLS 1.2 on UDP 49154 with a locally minted client certificate and OCF root verification (`ECDHE-ECDSA-AES128-GCM-SHA256`). Both returned `2.05` for authenticated `/oic/d` and `/oic/sec/acl`. On the washer the driver verified the identity again on a fresh session, read `/device/0` across nine blocks and confirmed `machine_state`, `remaining_time`, `energy` and `machine_remote_control` on refresh. The local owner confirmed a single persisted washer instance and device, both state and time capabilities, and four confirmed observations. No physical commands were sent. | The dryer's full enrollment and inventory, other models/firmware, start/pause/stop/power/option writes and readback, long reconnect/sleep behavior, OCF-PKI models and PSK/MFL-required models are unverified. AWS-LC currently lacks `ECDHE-PSK-AES128-CBC-SHA256` and `max_fragment_length`. |
| **UniFi Network** | `src/integrations/unifi_network/` setup, codec and fake-transport tests: pinned manual and discovered gateway probes, stable gateway/device/port identities, WAN and device status, client counts, port quality and Mbps, event deduplication, second-page recovery and gap warnings, auth rejection and zero writes. | Synthetic UDM-Pro (`4.0.0-synthetic`), AP, switch and ports on the default site; no real captures. | **Board verified (partial):** The owner enrolled one UDM Pro as the default gateway using a Network API key over HTTPS with the TLS leaf certificate pinned. The board recorded one confirmed gateway status observation. | Exact device firmware and UniFi OS/Network versions, packet capture, exact counts, traffic, ports, history/events/pagination, key/pin renewal, other gateway models and other API variants. |
| **UniFi Protect** | `src/integrations/unifi_protect/` setup, codec and fake-transport tests: pinned NVR probe, camera inventory, recording status, motion reconstruction, same-ID completion, ring events, paging/gaps, unsupported event endpoint and auth rejection. GETs only, no writes or media requests. | Synthetic Protect NVR (`5.0.0-synthetic`), G4 Doorbell and G4 Bullet shapes; no real captures. | **Unverified on hardware.** No live NVR, camera or doorbell was validated. | Actual firmware, API-key permissions, bootstrap size/fields, motion and ring timing, event retention/paging and certificate rotation. |
| **Apple Home / Apple TV / HomePod** | Design/decision only: existing Apple Home pairings are preserved; no code imports, resets, re-pairs or duplicates devices. `apple_tv_later` decision records an attended Apple TV Companion/AirPlay pairing plan and hardware gates; HomePods are home hubs/media receivers rather than a HomeKit inventory API; Matter/Thread remain deferred. No Apple integration code or test exists. | None. | No Apple Home pairing or Apple device was touched during board probing. | All of it: no HAP/AirPlay/Companion/Matter implementation or verification here; any future Apple TV media feature needs new transports, media capability kinds and attended PIN/owner testing. |

## Hardware gates (tasks/v1.md §5.5)

| Driver | Initial scope | Hardware gate |
|---|---|---|
| BLE | BlueZ discovery, manufacturer data decoding, GATT battery read and optional notifications. | Verify adapter, permissions, actual service, characteristic flags and reconnect on the VENTUNO Q. |
| Hue | Browse `_hue._tcp.local.`, pair by bridge button, local CLIP v2 HTTPS, enumerate resources, consume event stream and resync on gaps. | Verify bridge identity, credentials and actual light/sensor capabilities. Map service IDs to physical devices. |
| Somfy | Discover `_kizboxdev._tcp.local.`, TaHoma developer token, fetch setup, register event listener and fetch at most once per second. Renew expired listeners and reconcile. | Check gateway model and developer mode. Use feedback when available. RTS commands never imply confirmed position. |
| Daikin | Simulated reversible unit first; documented discovery or manual setup for the verified adapter. Prefer LAN. ONECTA separately with local consent. | Record model, firmware, controller and outdoor-unit grouping. Validate heat, off, setpoint and readback. Mark cloud-only models Internet-dependent. |
| Shelly | `_shelly._tcp.local.` Gen2–Gen9 unauthenticated energy meters, explicit local read-only opt-in, `em1`/`em1data` channels, signed power flow plus forward/returned energy over plain HTTP port 80. | Verify device identity, `auth_en=false`, model/firmware and channel count; confirm read-only observations over port 80 with zero writes. Channel roles remain manual and depend on CT wiring. |
| SmartThings | Local SmartThings OCF/CoAP-over-DTLS: manual host/port setup, self-signed certificate minting, OCF root verification, `/device/0` + leaf fallback, machine state/remaining time/energy/power and guarded start/pause/stop/power/wrinkle/sanitize actions. | Record exact model/firmware, secure port, authenticated `di`, capability inventory and remote-control behavior. Verify every write with readback, zero denied sends, timeout uncertainty and reconnect after appliance sleep; do not reset/re-register appliances. |
| UniFi Network | Local default-gateway suggestion or manual pinned HTTPS, default site, device/health/station snapshots and bounded event polling. | Verify the proposed gateway and interface independently. Record console, Network and device versions. Match the gateway, counts, port indices, speeds and WAN state to the console. Check recovery after key/pin rotation and verify only the listed GETs. |
| UniFi Protect | Manual pinned HTTPS, bootstrap **state** snapshot plus event metadata only. | Record console, Protect and camera versions. Verify NVR identity, camera/recording state, motion start/end, doorbell and missing-event behavior. Confirm zero writes, image requests or streams. |
| Apple Home / Apple TV / HomePod | Preserve current pairings and observe external changes through vendor bridges. Apple TV Companion/AirPlay control is a later attended feature with new media kinds/transports; HomePod is a hub/media receiver and has no HomeKit inventory API. | Do not import existing Apple Home, reset/re-pair accessories, or assume HomePod/Apple TV exposes a controllable HomeKit bridge. Any Apple TV feature needs an awake Apple TV for PIN/pairing, explicit owner approval, new transport/capability contracts and proof that Apple Home pairings/aliases survived; Matter/Thread stays deferred. |

## UniFi setup and hardware checks

See the [UniFi rows](#per-integration-matrix) for board results. The synthetic
fixtures do not establish firmware compatibility.

**Offline checks.** `tests/runtime_test.zig`
covers manual LAN destinations, gateway suggestions, changed routes and pinned
pairing; `src/core/runtime.zig` checks setup probes and remote filtering.
`rust/home-http/tests/transport.rs` exercises pinned TLS locally, including
wrong and expired certificates rejected before any HTTP bytes are sent.

1. Sign in to the **local UniFi OS console** as an administrator. In
   **Network → Integrations** (under **Control Plane** on some versions),
   select **Create New API Key**.
   For [Protect → Integrations](https://www.home-assistant.io/integrations/unifiprotect/#create-an-api-key),
   name the key and select **Create API Key**. Use dedicated, least-privileged
   keys, read-only where available. Copy each directly to local setup or its
   scoped secret store. Do not copy keys into the instance JSON or logs.
2. Obtain the TLS **leaf certificate** for that exact host and HTTPS port.
   On a trusted workstation, this Bash example prints the SHA-256 digest of
   the first certificate in DER form, not the PEM text, public key or chain:

   ```bash
   set -eo pipefail
   host=unifi.local
   port=443
   pin=$(openssl s_client -connect "$host:$port" -servername "$host" -showcerts </dev/null |
     openssl x509 -outform DER | sha256sum)
   printf '%s\n' "${pin%% *}"
   ```

   A network probe alone does **not** establish trust. Compare all 64 hex digits
   with the fingerprint from an independently trusted console session or a
   known-good leaf export (`openssl x509 -in console-leaf.pem -outform DER |
   sha256sum`). Stop on any error or discrepancy. Use the verified digest in
   [gateway pairing, manual setup or `--config`](configuration.md#unifi-network-and-protect).
3. Check that the installed versions accept `X-API-KEY` on these **private**
   proxy paths. A key that works on the public Integration API does not prove
   access here. Neither driver falls back to password login, cloud access,
   unpinned TLS or writes.

| Application | Read-only HTTPS requests |
|---|---|
| Network | `GET /proxy/network/api/s/default/stat/device`, `GET /proxy/network/api/s/default/stat/health`, `GET /proxy/network/api/s/default/stat/sta`, `GET /proxy/network/api/s/default/stat/event?_limit=100&_sort=-time` (older page adds `&_start=100`). |
| Protect | `GET /proxy/protect/api/bootstrap`, `GET /proxy/protect/api/events?limit=100&orderDirection=DESC` (older page adds `&offset=100`). Bootstrap is a JSON state snapshot. No video streaming, camera image snapshots or recording downloads. |

**Rotation and identity.** An authenticated HTTP 401/403 stops further requests
from that client until local reauthentication. Replace the scoped key, restart
`homed`, check fresh readings and revoke the superseded key. A TLS failure is
not proof that the key was rejected. On renewal, verify the new leaf independently,
update `settings.certificate_sha256` for the same instance and restart. Pins
are never learned automatically. The Network gateway `_id` and Protect `nvr.id`
are the stable vendor identities, checked again on open and refresh. A changed
vendor ID is rejected, not silently rebound. Network device identity uses the
normalized MAC (plus port index for a port); camera identity uses its vendor ID.

**Event limits.** This is polling, not a live stream or a complete event log.
The first successful event page after opening establishes a baseline without
replaying old triggers. Protect also reconstructs motion from that baseline.
Later polls deduplicate by vendor ID and can recognize a motion end on the
same ID. If a full 100-event page has no overlap with remembered IDs, the
driver tries one older page (two pages maximum). If that page is unsupported
or overlap is still lost, it logs an event gap. Unresolved target devices also
produce gap warnings rather than triggers on another device. Bursts and outages
can lose events. A first-page 404/405 permits state-only polling; Protect motion
is then unavailable. Treat unknown or unavailable motion as **no evidence**,
not an all-clear.

**Remote privacy.** Both integrations are excluded from remote snapshots, live
updates and availability by default. Projection requires separate opt-ins:
`network_identifiers` for Network and `occupancy` for Protect, including camera
status and motion. Projected names are `Network device` and `Camera`, not vendor
labels. Projection does not grant writes or remote setup.

## NPU / GenieX gate (§11)

The local inference adapter requests the `geniex_npu` backend (supervised,
loopback-only GenieX process on the Hexagon NPU) and records the requested and
actual backend, accelerator placement, time to first token, RSS and queue
statistics. `native_npu_accepted` is only true when hardware evidence reports an
NPU accelerator with a GenieX/Hexagon backend; **CPU execution or the simulated
fake backend can never satisfy the native NPU acceptance test** (the adapter
classifies `cpu_fallback`/fake as `cpu_execution`/`unavailable`).

**Unverified:** the board exposes Qualcomm FastRPC devices, but no GenieX
runtime, model or `llama.cpp` Hexagon backend was installed. The offline fake
(`--ai-sim-fake`) exercises explanation/propose/draft flow and queue bounds
only. The real HF Bucket/Xet and NPU acceptance gates remain open.

## Real HF Bucket / Xet deployment gap (§10)

**Production archive uploads are not implemented in this build.** The Zig
archive uploader has no verified production TLS transport for the Hub.
`homed` rejects `--archive-hub-endpoint` at startup, including with a configured
CA. Local sealing and the loopback test transport do not establish HTTPS
compatibility with the Hub. This gap is separate from the Rust LAN/device
transport and Rust HTTPS/WSS.

`tests/stage6_exit.py` uses a **loopback fake Hub**, not the HF client or a
real Bucket. It checks token renewal after a 401, a partial chunk PUT returning
503 with `x-received-offset`, and resumption of the remaining bytes at that
offset using the same upload ID. With stat checksums omitted, it requires
successful object GETs and compares every committed data part with the local
spool bytes and SHA-256 digest. It checks that a manifest is committed last.
Advancing the simulated clock ten years must purge an old local rule decision
while retaining the original archive jobs, records and published objects, with
zero DELETE requests to the live fake.

The dataset checks cover a local JSONL projection (schema and row count) under
simulated private-account eligibility and a verified opt-in operations job.
They do not run hosted SQL or establish provider retention guarantees.

**Unverified:** no real HF account, Bucket or Xet endpoint was reachable. CAS
upload alone does not publish an object; a real round trip with the official HF
client as an independent reader, Bucket path registration, quota/cost reporting
and Data Studio query validation remain open. The default remote export is off.

## AArch64 production evidence (§2)

Board: Arduino VENTUNO Q, Ubuntu 24.04.5, kernel `6.8.0-1089-qcom` aarch64,
Cortex-A78C/A55, 14 GiB RAM. Toolchains on board: Zig 0.17.1 (>= 0.17.0),
Rust 1.100.1 (>= 1.100.0), Bun 1.5.0, Python 3.12.3 with system SQLite 3.45.1
(`homed` links vendored SQLite 3.55.0).

**Board verified (final gate run):**

- `zig build test` passed (including discovery, BLE codec/host/D-Bus, storage,
  AI, archive, rules, replication and runtime suites).
- `zig build -Doptimize=ReleaseSafe` built `zig-out/bin/homed` for AArch64.
- `cargo test --workspace --locked` and
  `cargo build --release --workspace --locked` passed for AArch64.
- UI `bun run check`, `bun test` (134 tests) and `bun run build` passed with
  Bun 1.5.0.
- `python3 tests/measurements.py --cycles 10 --workload-only` passed all six
  workloads on the board. The automatic I/O backend selected
  `linux_io_uring` (fallback reason `none`); the forced fallback workload also
  passed with identical effects and event sequence.
- `python3 tests/restore_drill.py` passed on the board.
- Measurement SQLite helpers were changed to open read-only URI connections
  while `homed` runs after a board failure where Python SQLite 3.45.1 closed a
  read-write connection and removed the running daemon's SQLite 3.55 WAL/SHM
  files.

**Board hardware probes:**

- Production mDNS discovery returned the real Hue bridge candidate and ranked
  reachable private IPv4/ULA addresses ahead of scoped link-local IPv6.
- The Rust `home-http transport` service completed real TLS to the Hue bridge,
  verified the leaf certificate identity and rejected a wrong identity and a
  metadata destination (see Hue row above).
- Production BlueZ D-Bus discovery connected to the real system bus and scanned
  with adapter `hci0`; real GetManagedObjects parsing was fixed and verified.
- Read-only live Shelly driver run: mDNS auto-discovery observed a Shelly
  Pro EM 50 via `_shelly._tcp.local.`; the production Rust `home-http transport`
  service and `homed` then ran with a persisted explicit local-opt-in config,
  enumerated `em1:0` and `em1:1` (`power_flow`, `energy`, `energy_returned`) and
  persisted confirmed observations over unauthenticated port-80 HTTP GETs with
  no headers, TLS or writes; `homed`/transport logs were clean (see Shelly row
  above).
- Hue re-discovery on 2026-12-22 returned the reconnected bridge at
  `192.168.0.44` (`bridgeid=ecb5fafffea3102f`, `modelid=BSB002`, SRV port 443);
  HTTPS `GET /api/0/config` returned Hue Bridge model `BSB002`, API `1.78.0`
  and software `1978753000`. No pairing or actuation was performed.
- Real Hue button pairing, physical Hue actuation and Shelly writes were
  **not** performed.

**Board measurements (10-cycle workload, simulated device state):** all six
workloads passed; empty-baseline peak RSS was about 11.6 MiB, prefilled-baseline
peak RSS about 12.7 MiB, and startup-to-ready about 0.24–0.36 s across the final
run. Direct-command micro-benchmark on the board (8 s loop) improved from 163
commands (avg 46.46 ms, p50 46.27 ms; 3.75 s task-clock) before the Wave 2
optimizations, through 226 commands after storage/AI changes, to 231 commands
on the final event-loop run (avg 32.15 ms, p50 31.68 ms; 2.30 s task-clock; an
earlier Wave 2 run measured 246 commands at avg 29.81 ms) — roughly +42–51%
throughput, −31–36% average latency and a ~39% task-clock reduction versus
baseline. The storage/WAL durability settings (`synchronous=FULL`, WAL) were
unchanged.
Perf showed the dominant cost moved from repeated SQLite prepare/constraint
compilation to `sqlite3VdbeExec`. Board filesystem `fsync` measured ~5.4 ms p50.
`home-http local` `/healthz` baseline measured 1379 keep-alive requests in 6 s
(~4.34 ms avg) on the board. These are simulated-device, single-board runs, not
a production latency guarantee.

**Still unverified:**

- systemd unit installation/hardening on the board (requires privileged install;
  units and socket/group model are supplied but were not installed here);
- physical power-loss/durability and storage-exhaustion behavior on eMMC;
- production service sandbox behavior for io_uring (the ring worked in a normal
  user process; the systemd unit was not installed);
- full physical hardware gates for Hue, BLE battery, Somfy, Daikin, Shelly and
  SmartThings listed above (SmartThings board evidence is limited to the
  authenticated DTLS/CoAP read path; no appliance writes were performed);
- UniFi Protect and the remaining UniFi Network checks listed in the
  [matrix](#per-integration-matrix);
- Shelly authenticated devices (`auth_en=true`), HTTPS/TLS and Shelly cloud
  access, Pro3EM `EM`/`EMData` channels, and automatic channel-role derivation
  (real role mapping depends on CT wiring).

**Rust LAN transport trust limitation:** for vendor LAN certificates whose leaf
is sent without its issuer (for example the Hue bridge self-signed vendor leaf),
the transport verifies certificate validity, exact CN/SAN identity matching and
TLS key possession, but not an independent vendor CA chain. This CN/SAN path
does not pin the certificate. UniFi uses a separate owner-pinned leaf check as
described above. Public/WebPKI clients keep normal chain verification and
existing Space/connector modes remain TLS 1.3-only.

## §12 delivery checklist (confirmed on the development host and board probes)

- No Internet-facing listener (board IPC is Unix sockets only; local HTTP binds
  loopback; connector is outbound-only; device transport binds only a Unix
  socket and makes outbound connections).
- No remote setup endpoint (discovery/pairing/setup/instance administration are
  local-owner routes; the Space router omits them).
- No committed credentials (examples use `REPLACE` placeholders; tests assert
  fixture credentials never reach SQLite, logs or backups).
- No sensitive log lines (secret values, raw BLE addresses, household activity,
  prompts and tokens are redacted; asserted by the drill and stage tests).

See [security.md](security.md) for the full hardening checklist and residual risk.

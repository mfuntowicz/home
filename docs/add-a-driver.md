# Add a driver

A driver is one directory under `src/integrations/` plus a rebuild. `homed`
discovers integration directories at build graph construction time, validates
each module at comptime, and generates a typed dispatch registry into the build
cache. You never edit a global driver list, `build.zig` or a registry file.

The complete proof is `tests/stage1_exit.py`: it adds a driver using only a new
directory, rebuilds, observes the device, changes a value, restarts without
duplicate effects, and fails compilation on an invalid driver. It exits 0 on a
clean tree.

## Directory layout

```text
src/integrations/<id>/
  root.zig        # required: manifest + Driver (see below)
  codec.zig       # optional: vendor message codec, validated at the boundary
  client.zig      # optional: transport/session client
  setup.zig       # optional: pairing/setup state-machine helpers
  fixtures.zig    # optional: sanitized vendor fixtures for tests
  gatt.zig        # optional: BLE service/characteristic helpers (BLE drivers)
```

Rules enforced by the registry scan (`src/home/registry_gen.zig`):

- The directory name matches `[a-z][a-z0-9_]*` (for example `hue`, `daikin_lan2`).
- `root.zig` is a regular file inside the source tree (symlinks are allowed only
  inside the source tree).
- `manifest.id` equals the directory name; IDs are unique across the registry.
- Directory membership participates in build invalidation: adding or removing a
  directory reruns the build without editing any checked-in file.

## Manifest and Driver contract

`root.zig` exports two declarations, checked against the exact types in
`src/home/validate.zig`:

```zig
pub const manifest: h.Manifest = .{
    .id = "<folder>",          // must equal the directory name
    .name = "Human name",
    .config_version = 1,       // starts at 1
    .link = .local_push,       // .local_push | .local_poll | .cloud
    .matches = &.{.{ .mdns = "_example._tcp.local." }},
    .capabilities = &.{ .power, .brightness },
};

pub const Driver = struct {
    pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step { ... }
    pub fn init(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Driver { ... }
    pub fn enumerate(self: *Driver, sink: *h.Inventory) h.DriverError!void { ... }
    pub fn refresh(self: *Driver, out: *h.Sink) h.DriverError!void { ... }
    // Optional hooks; the generated adapter dispatches only what exists.
    pub fn poll(self: *Driver, out: *h.Sink, budget_ms: u32) h.DriverError!void { ... }
    pub fn execute(self: *Driver, cmd: h.Write) h.DriverError!h.Delivery { ... }
    pub fn deinit(self: *Driver) void { ... }
    pub fn onAdvertisement(self: *Driver, ad: h.BleReport, out: *h.Sink) h.DriverError!void { ... }
    pub fn onGattValue(self: *Driver, value: h.GattValue, out: *h.Sink) h.DriverError!void { ... }
};
```

Required entry points and their contract:

| Entry point | Required effect |
|---|---|
| `setup` | Static step function before an active instance exists. Reads the selected candidate, validates one input, returns one next step. Discovered and manual entry share it. Step tokens are issued by the flow; stale responses are rejected. |
| `init` | Open one verified instance using a scoped credential reference (`config.secret`). Return an initialized driver or release partial resources on error. |
| `enumerate` | Emit `Inventory.device(external_id, name)` then `Inventory.capability(key, descriptor)` for every declared capability kind. Enumeration is staged atomically; a failed enumeration cannot delete existing resources. |
| `refresh` | Emit current observations with `Sink.observe(key, value, quality, observed_utc_ms)`. Runs at startup, after gaps, and on the poll schedule. |
| `poll` | Required for driver-owned push streams; optional for polling drivers. Drain available changes within budget; use `Sink.event(key, value, vendor_event_id)` for transient actions. |
| `execute` | Required when any declared capability is writable. One explicit key per invocation; revalidate at the vendor boundary. Return `.submitted`, `.rejected` or `.uncertain`; a timeout after a possible write is `.uncertain` and is never replayed. |
| `deinit` | Optional, but required in practice for drivers with private resources: stop streams, release handles and free exactly once after a successful init. |

Optional module-level hooks:

- `pub fn identify(ad: h.Advertisement) ?h.Hint` — pure vendor-metadata
  filter (external ID hint + display model). No I/O inside matching.
- `pub fn discover(ctx: *h.DiscoveryContext) h.DriverError!void` — vendor
  active discovery. Required when a `.vendor` match is declared. The host
  supplies enabled interfaces, deadline, transport limits and the candidate sink.
- `Driver.onAdvertisement` / `Driver.onGattValue` — host-managed BLE callbacks.
  Queued on the same serialized instance context; a driver never starts a second
  scanner or opens a raw HCI socket.

Capability kinds come from the shared catalog in `src/home/catalog.zig`
(power, brightness, color temperature, RGB, motion, illuminance, contact,
temperature, humidity, battery, button, climate mode, target temperature, fan
mode, cover position, cover action, energy, power draw, power flow,
returned energy). `h.descriptor(kind)`
is the single source of descriptors; add a new shared type only when its
semantics cannot be expressed with the existing catalog.

## Comptime validation and error format

`zig build` (and `zig build test`) compiles every registry entry and calls
`h.validate.integration(folder, module)`. Violations are compile errors with the
format:

```text
<integration '<id>', field '<field>': <detail>
```

The check covers:

- root must be a struct namespace with `manifest` and `Driver` declarations;
- `manifest.id` equals the folder name; `name` non-empty; `config_version >= 1`;
- capability kinds are unique and canonical in the catalog;
- writable capabilities (read_write/action) require `execute`;
- a `.local_push` driver without a BLE matcher requires `poll`; a BLE matcher
  requires `onAdvertisement` and/or `onGattValue`;
- `.cloud` integrations cannot declare local discovery matches;
- mDNS matches are canonical lowercase ending with a dot; SSDP matches are
  printable non-empty; vendor matches name a reviewed routine and require the
  module `discover` hook;
- BLE matchers must specify `service_uuid`, `company_id` or `manufacturer_prefix`;
  `manufacturer_prefix` requires `company_id` and is bounded to 27 bytes;
  `service_uuid` must not be all-zero;
- every declared function signature must match the contract exactly.

Registry-scan failures (bad directory name, duplicate ID, symlink escaping the
source tree) are reported by the build as
`integration '<id>': field '<field>': <detail>` before compilation.

## Fixtures, samples and production builds

- Release registry: immediate children of `src/integrations/` with `root.zig`.
  `zig build` compiles only this registry.
- Fixture registry: `tests/fixtures/integrations/` (currently the `sample`
  driver). `zig build test` always compiles it, exercises every fixture driver's
  declarations, and runs each integration's embedded test block.
- `zig build -Dfixtures=true` adds the fixture registry to `homed` for local
  experimentation. The default release build excludes it, so the sample driver
  is never part of a production build.
- `zig build` also compiles each compile-fail fixture under
  `tests/fixtures/invalid/` as a `check_invalid_<case>` object with
  `expect_errors` containing the expected diagnostic. These cases prove invalid
  drivers fail compilation with a named diagnostic:

| Fixture | Expected diagnostic |
|---|---|
| `id_mismatch` | `[integration 'id_mismatch', field 'id']` |
| `duplicate_capability` | `[integration 'duplicate_capability', field 'capabilities']` |
| `missing_execute` | `[integration 'missing_execute', field 'execute']` |
| `missing_discover` | `[integration 'missing_discover', field 'discover']` |
| `missing_poll` | `[integration 'missing_poll', field 'poll']` |
| `invalid_match` | `[integration 'invalid_match', field 'matches']` |
| `cloud_local_match` | `[integration 'cloud_local_match', field 'matches']` |
| `wrong_signature` | `[integration 'wrong_signature', field 'refresh']` |

The `illegal_directory_name` fixture (`Bad-Name`) is exercised by the registry
scan tests in `tests/harness/registry_test.zig`.

## Test harness

Drivers are tested before production code, with the shared harness under
`tests/harness/`:

- `context.zig` `TestHarness` bundles a fake clock, bounded scratch,
  cancellation, redacting logger, keyed transport, keyed secrets, a fake BLE
  service and a fault injector into one deterministic `h.Context`.
- `transport.zig` `KeyedTransport` scripts replies per request key and records
  every request; faults are injected at the transport boundary.
- `ble.zig` `FakeBle` scripts GATT reads and records subscribe/unsubscribe/write
  calls, mirroring the host contract that read values are borrowed.
- `secrets.zig` `KeyedSecrets` fails closed on unknown or cross-scope
  references (`Unauthorized`).
- `flow.zig` `FakeFlow` issues unique step tokens, rejects stale responses and
  verifies every returned step carries the issued token.
- `discovery.zig` `RecordingDiscovery` and `sink.zig` record candidates and
  observations with copied ownership.
- `faults.zig` `FaultInjector` injects one-shot errors (transport, BLE, secret).

Every driver test block embedded in its module runs under `zig build test` as a
separate artifact (`release_<id>_tests` / `fixture_<id>_tests`). Cover at
minimum: duplicate discovery, changed endpoint, enrollment rejection, malformed
payload, reconnect, cancellation, repeated init/deinit, a successful read and a
denied write.

## Walkthrough: the sample driver

The reference fixture is `tests/fixtures/integrations/sample/root.zig`. It shows
a `local_poll` driver with mDNS matching, a typed setup form (host/PIN/secret/
enum/boolean/text fields), an `identify` filter, a vendor `discover` routine,
transport-keyed `refresh`/`poll`/`execute`, BLE `onAdvertisement`/`onGattValue`
decoding, and a one-shot `deinit`. Its tests live in
`tests/harness/integration_test.zig` and `tests/harness/registry_content_test.zig`,
which assert:

- generated registries expose sorted IDs matching manifests;
- the test registry contains `sample` while the release registry stays separate;
- declarations validate against the catalog.

To add your own driver:

1. Create the directory and fixtures/tests first:
   `src/integrations/<id>/` with `root.zig` and a `fixtures.zig` of sanitized
   vendor captures. Write the failing tests (manifest declarations, duplicate
   discovery, malformed payload, denied write, reconnect, cancellation).
2. Run the tests and observe the expected failure:
   `zig build test` (the driver is not in any registry yet, or the manifest is
   invalid).
3. Add the manifest and the minimal codec/client. Keep driver state owning its
   long-lived buffers; never retain borrowed JSON/DNS/SQLite pointers.
4. Rebuild: `zig build && zig build test`. The registry picks up the directory
   automatically; no registry edit.
5. Prove the end-to-end flow the way `tests/stage1_exit.py` does: configure the
   instance in the JSON config array, boot `homed` with `--simulator-state`,
   observe the device through the IPC snapshot, change a value, restart, and
   verify identity/state recovery without duplicate effects.

## Proof

`python3 tests/stage1_exit.py` performs all of the above against the real built
binary and exits 0: add a driver with only a new directory, rebuild, observe,
change a value, recover after restart with deduplicated retries, fail
compilation on an invalid driver with a named diagnostic, and finish with a green
rebuild. It cleans up every temporary directory and staged driver directory in
its `finally` block.

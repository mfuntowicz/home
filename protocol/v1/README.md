# Home protocol v1

This directory is the shared wire contract for the home controller: Zig `homed`, Rust `home-http`, and the TypeScript Svelte UI. It contains JSON Schemas (draft 2020-12) and shared valid/invalid fixtures. All schemas are self-contained and use only internal `$ref` values.

## Compatibility requirement

> Maintain compatible Rust, Zig and TypeScript fixtures for every request, event and error.

The fixtures in this directory are normative for all three consumers. Rust `home-http`, Zig `homed`, and the TypeScript UI must load the same files from the repository rather than keep language-local copies. Valid fixtures must pass schema validation in every consumer. Invalid fixtures must be rejected for the single documented reason named in the invalid-rule table below.

There are no placeholder schemas or fixtures for undecided §7 messages. Every board IPC kind, browser REST operation, replication frame, command request, and rules JSON message in §6 and §7 is represented.

## Versioning policy

- The protocol version is the integer `v` field on every envelope and rules document. Current version is `1`.
- All v1 input schemas are strict. Consumers must reject `v != 1`, unknown envelope or frame kinds, unknown body fields, unknown command fields, unknown request fields, unknown rule fields, unknown enum values, malformed values, duplicate JSON keys, and non-UTF-8 payloads.
- Within v1, documentation clarifications may change this README without changing wire behavior. Any change to a field name, field type, required field, enum value, unit, kind, status, endpoint shape, or size limit requires a new protocol version because strict consumers cannot ignore added or changed fields. Error `code` strings are opaque and may be extended without a version bump; the error shape and status mapping may not change without a version bump.
- Schema and fixture changes must be accompanied by compatible Rust, Zig, and TypeScript fixture updates in the same change. A consumer that accepts a v1 fixture set the other consumers reject is incorrect.
- **Approved v1 capability extension (2026-12-22):** the SmartThings appliance kinds `machine_state`, `remaining_time`, `machine_action`, `wrinkle_prevention`, `sanitize`, and `machine_remote_control` and the `seconds` descriptor unit are added to v1 by explicit owner decision, with Zig, Rust, TypeScript, and schema updates landed together. Remote-writable capability allowlists remain unchanged.
- **Approved v1 capability extension (2026-12-22):** the UniFi Network/Protect kinds `device_status`, `wan_status`, `client_count`, `port_state`, `link_speed`, `recording_state`, and `event` and the `count` and `Mbps` descriptor units are added to v1 by explicit owner decision, with Zig, Rust, TypeScript, and schema updates landed together. These kinds are read-only and not remote-writable; remote-writable capability allowlists remain unchanged.
- **Local v1 IPC extension:** `instances` adds the owner-only `rename_device` request and `renamed_device` receipt. Existing clients need not send either action. No existing request or reply shape, browser API or replication frame changes.

## Units and value encoding

| Quantity | Wire representation | Example | Rejection rule |
|---|---|---|---|
| Temperature | Integer tenths of a degree Celsius | `215` for 21.5 °C | Fractional JSON numbers such as `21.5`, NaN, overflow, or implicit unit changes are rejected. |
| Percentage | Integer points | `40` for 40% | Non-integers and fractional points are rejected. |
| Energy | Integer Wh | `1250` | Non-integers and overflow are rejected. |
| Count | Non-negative integer count | `12` | Non-integers, negative values, and overflow are rejected. |
| Link speed | Non-negative integer Mbps | `1000` for 1000 Mbps | Non-integers, negative values, overflow, and implicit unit changes are rejected. |
| Wire time | Non-negative integer UTC milliseconds | `1766352000000` | Non-integers, negative values, and overflow are rejected. |
| Revision | Canonical decimal string, `0`..`9223372036854775807` | `"34"` | A JSON number, leading zero, noncanonical form, or value outside signed 64-bit range is rejected. |
| Epoch | Opaque non-empty string | `"boot-6dd9"` | Empty strings are rejected. |
| Capability value | Boolean, i64 integer in descriptor units, non-empty enum symbol, 3-byte RGB array, or `null` trigger | `true`, `75`, `"heat"`, `[255, 128, 0]`, `null` | Wrong types, unknown enum values, fractional numbers, malformed RGB, and overflow are rejected. |

- Temperature, percentages, energy, and other numeric capability values are integers on the wire. Fractional JSON numbers are invalid even when the decimal fraction looks natural in a UI.
- `off`, a missing value, and zero remain distinct. A missing observation is represented by absence of the observation; boolean `false`, integer `0`, and enum `"off"` are explicit values.
- `null` is the wire representation of a void trigger (an action or a read-only event). It is not a substitute for a missing required field.
- Descriptor units use canonical strings such as `boolean`, `percent`, `tenths_c`, `lux`, `Wh`, `rgb`, `count`, `Mbps`, and `symbol`. The driver boundary performs explicit conversion and range checks; protocol consumers never reinterpret units implicitly.

### UniFi v1 compatibility

The approved extension uses existing snapshot and observation shapes. All seven
kinds have `access: "read"`. The board emits the following units on both local
IPC and replication; the browser API preserves them unchanged.

| Descriptor kind | Wire `unit` | Observation `value` |
|---|---|---|
| `device_status` | `symbol` | `online`, `offline`, `degraded`, `pending`, `upgrading`, `unknown` |
| `wan_status` | `symbol` | `up`, `down`, `degraded`, `unknown` |
| `client_count` | `count` | Integer 0–1,000,000, step 1 |
| `port_state` | `symbol` | `up`, `down`, `disabled`, `unknown` |
| `link_speed` | `Mbps` | Integer 0–1,000,000, step 1 |
| `recording_state` | `symbol` | `recording`, `idle`, `disabled`, `unavailable`, `unknown` |
| `event` | `boolean` | `null` (void trigger), not an on/off state or a writable action |

Enum descriptors list their symbols in `enum_values`. Zero precision is omitted
from the numeric descriptors. `none` is not the producer's wire unit. The v1
schemas require a nonempty unit string, not a closed unit enum; they do not
cross-check observation values against a separate descriptor. Check canonical
unit spelling and typed values at the producer/consumer boundary. No new
command, SSE event type or remote write permission is introduced.

## Byte framing

### Board IPC

Board IPC uses pathname Unix sockets under `/run/homed`, mode `0660`, with dedicated groups and directory permissions. Peer UID is checked with `SO_PEERCRED`, and each permitted identity is bound to a fixed handler set.

- `local.sock` allows authenticated local operations, including owner-only setup and policy changes. Only the local Rust service can connect. Messages use `ipc-envelope.schema.json`.
- `remote.sock` allows filtered subscription, authorization exchange, and constrained control. Origin is derived from the socket; supplied roles, local flags, and device IPs are ignored. Each length-prefixed payload is a raw `replication-frame.schema.json` frame, not a local IPC envelope wrapping that frame.
- The archive worker reads sealed files from its private spool and returns receipts through a restricted local interface. It has no command socket.
- The inference process receives only narrow model input. It has no command socket.

Each IPC message is:

~~~text
[4-byte unsigned big-endian length N][exactly N bytes of UTF-8 JSON envelope]
~~~

- `N` is checked before allocation and must be `1` through `262144` (256 KiB). The smaller 8 KiB limit also applies to replication commands on `remote.sock`.
- The frame contains exactly one JSON envelope. Trailing bytes, invalid UTF-8, malformed JSON, duplicate JSON keys, unknown fields, `v != 1`, and malformed bodies are rejected.
- Malformed streams are closed; streams are not repaired or resynchronized implicitly.
- Large snapshots are chunked into numbered parts with one terminal marker. Partial snapshots never replace valid state.

### Browser REST and SSE

The browser API uses same-origin HTTPS REST and server-sent events. Every endpoint is authenticated except login and a minimal liveness probe. The remote build hides unsupported routes at the server router. REST request and response bodies are UTF-8 JSON. `GET` requests have no JSON body; documented query fields are encoded as query parameters. SSE event data is UTF-8 JSON; the SSE `id:` field carries `event_id`, and resume uses `Last-Event-ID` or a snapshot request.

Open the SSE subscription before requesting a fresh snapshot. Buffer events while the request is in flight, apply the snapshot, then consume the buffered events in order. Deduplicate by `event_id` within an epoch, not by revision: several updates can have the same aggregate revision. A `resync` event has only `type`, `event_id`, `epoch` and `revision`. It invalidates the projection after a replica replacement. Record its cursor before resuming, disable writes and fetch a new snapshot; do not apply the marker as a state change. Check pending command IDs with `GET /v1/commands/{id}` rather than resubmitting them.

### Replication frames

The board initiates WSS to exactly one configured `wss://<space>.hf.space/v1/connect` endpoint over port 443. There is no home WAN listener, router forwarding, VPN, mTLS, or general reverse proxy. Each WebSocket message contains one replication frame, without the Unix socket length prefix. The required envelope keys are `{v, kind, request_id, body}` on both hops. `request_id` is always a non-empty string; for unsolicited frames such as heartbeat and delta it is a unique sender-generated frame ID.

- The wide snapshot limit is separate from the command limit: snapshot and general frames are capped at 256 KiB (262144 bytes), while `command` frames are capped at 8 KiB (8192 bytes), including the JSON envelope.
- The board sends heartbeats every 15 s by default and the connection is marked offline after 45 s without a valid frame.
- Reconnect uses jittered 1–60 s backoff. Duplicate frames are dropped. On a gap or stale epoch, writes stop and a resync is requested. A consistent snapshot is captured at revision R, later deltas are buffered, and R+1 onward is delivered. Replay from a bounded ring if possible; otherwise replace state atomically from a full snapshot.
- `challenge_id`, `grant_id` and `freshness_token` are each 16 bytes encoded as **32 lowercase hexadecimal characters**. A grant's `scope` contains 1–256 distinct target IDs within the frame limit.
- The board initiates the connection; the Space relays commands on the established connection. Unsupported directions and message kinds are rejected. The Space never queues offline device commands.

## Envelope contract

Every board IPC and replication frame uses:

```json
{
  "v": 1,
  "kind": "command",
  "request_id": "req-ipc-command-1",
  "body": {
    "command_id": "018fd7e6-40b5-75a0-972d-44c2f78ccd78",
    "target": "living-room-climate-mode",
    "value": "heat",
    "expected_epoch": "boot-6dd9",
    "expected_revision": "34"
  }
}
```

Required envelope fields:

| Field | Requirement |
|---|---|
| `v` | Integer, exactly `1`. |
| `kind` | One of the documented kinds for the surface. Unknown kinds are rejected. |
| `request_id` | Non-empty string. It correlates requests, results, errors, and frames. |
| `body` | Strict kind-specific object. Unknown body fields are rejected. |

Local IPC envelopes may also carry `traceparent` on trusted hops. Version `00` uses `00-<32 lowercase hex trace ID>-<16 lowercase hex parent span ID>-<2 lowercase hex flags>`. Both IDs must be nonzero. See `protocol/v1/ipc/valid/setup-typed-form.json`. The field is not part of a replication frame.

The example above is the §6 command request shape embedded in the `command` IPC body. REST `POST /v1/commands` uses the same fields plus the outer `v` field as the standalone command request schema.

## Board IPC kinds and fixture index

All IPC fixtures validate against `protocol/v1/schemas/ipc-envelope.schema.json`.

| Kind | Direction and purpose | Body shape | Valid fixture |
|---|---|---|---|
| `snapshot` | Local Rust ↔ `homed`. [Optional conditional poll](#local-snapshot-polling) and numbered snapshot parts; `final=true` is the terminal marker. | `snapshot_id`, `part`, `final`, `epoch`, `revision`, `areas`, `devices`, `descriptors`, `observations` | `protocol/v1/ipc/valid/snapshot.json`, `protocol/v1/ipc/valid/snapshot-unifi.json` |
| `command` | Local Rust → `homed`. Absolute command request; remote toggle and relative changes are rejected. | `command_id`, `target`, `value`, `expected_epoch`, `expected_revision` | `protocol/v1/ipc/valid/command.json` |
| `commands` | Local Rust ↔ `homed`. Read an existing command’s status. | `action` is `status` | [Local requests and replies](#local-requests-and-replies) |
| `result` | `homed` → caller. Command state-machine outcome. | `command_id`, `status` | `protocol/v1/ipc/valid/result.json` |
| `error` | Either side. Sanitized failure for the correlated `request_id`. | `code`, `message`, `retryable` | `protocol/v1/ipc/valid/error.json` |
| `discovery` | Local Rust ↔ `homed`. Scan, list, ignore, restore or confirm endpoint changes. | `scan`, `scan_started`, `candidates`, `set_ignore`, `ignore_result`, `ignored`, `pending_locators`, `confirm_locator` or `locator_confirmed` | `protocol/v1/ipc/valid/discovery.json`, [Local requests and replies](#local-requests-and-replies) |
| `rules` | Local Rust ↔ `homed`. Read or change versioned rules. | `list`, `put` or `delete` | [Local requests and replies](#local-requests-and-replies) |
| `history` | Local Rust ↔ `homed`. Page through capability samples. | `query` or `rows` | [Local requests and replies](#local-requests-and-replies) |
| `instances` | Local IPC ↔ `homed`. Read or update configured instances, or set a device alias as the local owner. | `list`, `patch`, `patched`, `rename_device` or `renamed_device` | [Local requests and replies](#local-requests-and-replies) |
| `setup` | Local Rust ↔ `homed`. Start, advance, cancel, or current setup step. | `action` is `start`, `advance`, `cancel`, or `step` | `protocol/v1/ipc/valid/setup.json`, `protocol/v1/ipc/valid/setup-typed-form.json` |
| `remote` | Local Rust ↔ `homed`. Local-owner remote-control policy and authorization exchange only; remote-socket and non-local identities are denied. | `action` is `status`, `set_targets`, `challenge`, `verify_result`, `revoke`, or `kill_switch`; responses carry only the documented result fields | `protocol/v1/ipc/valid/remote-status.json`, `protocol/v1/ipc/valid/remote-set-targets.json`, `protocol/v1/ipc/valid/remote-challenge.json`, `protocol/v1/ipc/valid/remote-verify-result.json`, `protocol/v1/ipc/valid/remote-revoke.json`, `protocol/v1/ipc/valid/remote-kill-switch.json`, `protocol/v1/ipc/valid/remote-status-response.json`, `protocol/v1/ipc/valid/remote-challenge-response.json`, `protocol/v1/ipc/valid/remote-verify-result-response.json`, `protocol/v1/ipc/valid/remote-ok-response.json` |

Every descriptor and observation carries a non-empty `device_id` equal to the owning device's `id` in the assembled snapshot. The `target` identifies a capability; do not infer ownership from a target prefix. See `protocol/v1/ipc/valid/snapshot.json`, `protocol/v1/api/valid/snapshot-response.json` and `protocol/v1/replication/valid/snapshot_part.json`. Observation changes in SSE and replication deltas carry the same `device_id`.

In a `typed_form` step, `fields[].options` contains objects with exactly two non-empty strings: `value` and `label`. Display `label` but submit `value` under the field name in `input.values`. For example, show `Heat` and submit `"heat"`. A separate `selection` step still uses `{id, label}` options.

Command statuses are `accepted`, `submitted`, `confirmed`, `assumed`, `unknown`, `failed`, `rejected`, `expired`, and `conflict`. A confirmed status requires fresh device evidence. An uncertain delivery is reported as `unknown`, never blindly replayed.

Remote-control fixtures are local-owner only. Requests carry `action`; responses omit `action` and contain only the documented result fields. Numeric remote policy values use `[min, max]` inclusive integers; enum, boolean and rgb values use typed value arrays. `challenge_b64` is 32 bytes encoded as 44 standard base64 characters including the trailing `=`. `challenge_id` and `grant_id` are 32 lowercase hex characters, and `fingerprint` is 64 lowercase hex characters. Remote sockets and non-local identities cannot send this kind.

### Local snapshot polling

Only the authenticated service on `local.sock` can opt in. Send a `snapshot` with `part: 1`, `final: true`, `revision: "0"` and empty `areas`, `devices`, `descriptors` and `observations`. Start each connection with `snapshot_id: "poll:0"` and `epoch: "local"`. After a complete reply, use `poll:N` and the epoch of the committed snapshot. Keep only one poll outstanding.

The cursor is a positive canonical decimal `u64` scoped to the board epoch. It tracks changes to the local projection, **not** the maximum capability revision. Replies reuse the request ID and the existing `snapshot` body:

| Reply `snapshot_id` | Meaning |
|---|---|
| `full:N` | Replace the entire projection and save cursor `N`. Required for `poll:0`, an invalid or missed cursor, an epoch mismatch, or changes that cannot be merged, including metadata, availability, access and removals. |
| `same:N` | The projection and aggregate `revision` are unchanged. All four arrays are empty; keep the snapshot and cursor without publishing an update. |
| `delta:N:M` | Only `observations` is populated. Insert or replace each complete row by `target` with its existing descriptor and matching `device_id`, retaining other rows. Save cursor `M > N`. Changes can include just quality, observation time, desired value or pending command, even when `revision` is unchanged. |

Delta revisions must not decrease, either per target or in aggregate. No observation revision may exceed the aggregate. A rollback or an aggregate change with no changed observation requires a full reply.

For `same` and `delta`, the epoch and base cursor `N` must match the committed snapshot. All parts of a poll reply must agree on request ID, snapshot ID, epoch and revision. Apply the result and advance the cursor atomically only after the final consecutive part. On a gap, invalid reply or disconnect, keep the last complete snapshot and restart with `poll:0`. Malformed reserved reply IDs are not legacy snapshots.

Other snapshot requests still receive complete snapshots. A legacy server's ordinary snapshot ID denotes a complete replacement without a cursor. The convention does not apply to `remote.sock`, replication, REST or SSE.

### Local requests and replies

These exchanges are restricted to the authenticated local service on `local.sock`. They are not replication frames and are unavailable to the remote connector. Replies reuse the request ID. Each cell below gives the `action` followed by all other fields. Fields are required unless marked optional; `null` is a value, not an omitted field.

| Kind | Request | Reply | Fixtures (request, reply) |
|---|---|---|---|
| `commands` | `status`: `command_id` | `status`: `command_id`, `status` | `protocol/v1/ipc/valid/commands-status.json`, `protocol/v1/ipc/valid/commands-status-response.json` |
| `rules` | `list` | `list`: `rules`, `revisions` | `protocol/v1/ipc/valid/rules-list.json`, `protocol/v1/ipc/valid/rules-list-response.json` |
| `rules` | `put`: `expected_revision`, `rule` | `put`: `rule`, `revision` | `protocol/v1/ipc/valid/rules-put.json`, `protocol/v1/ipc/valid/rules-put-response.json` |
| `rules` | `delete`: `rule_id`, `expected_revision` | `delete`: `rule_id`, `deleted: true` | `protocol/v1/ipc/valid/rules-delete.json`, `protocol/v1/ipc/valid/rules-delete-response.json` |
| `history` | `query`: `target`, `start_utc_ms`, `end_utc_ms`, `resolution`, `cursor`, `limit` | `rows`: `rows`, `next_cursor` | `protocol/v1/ipc/valid/history-query.json`, `protocol/v1/ipc/valid/history-rows.json` |
| `instances` | `list` | `list`: `instances` | `protocol/v1/ipc/valid/instances-list.json`, `protocol/v1/ipc/valid/instances-list-response.json` |
| `instances` | `patch`: `instance_id`, `patch` | `patched`: `instance` | `protocol/v1/ipc/valid/instances-patch.json`, `protocol/v1/ipc/valid/instances-patched.json` |
| `instances` | `rename_device`: `device_id`, `expected_epoch`, `expected_name`, `name` | `renamed_device`: `device_id`, `name` | `protocol/v1/ipc/valid/instances-rename-device.json`, `protocol/v1/ipc/valid/instances-renamed-device.json` |
| `discovery` | `scan`: optional `integrations` | `scan_started`: `scan_id`, optional `ble` and `history` | `protocol/v1/ipc/valid/discovery-scan.json`, `protocol/v1/ipc/valid/discovery-scan-started.json` |
| `discovery` | `candidates`: `candidates: []` | `candidates`: `candidates`, optional `ble` and `history` | `protocol/v1/ipc/valid/discovery-candidates.json`, `protocol/v1/ipc/valid/discovery-candidates-response.json` |
| `discovery` | `set_ignore`: `candidate_id`, `ignored` | `ignore_result`: `candidate_id`, `ignored` | `protocol/v1/ipc/valid/discovery-set-ignore.json`, `protocol/v1/ipc/valid/discovery-ignore-result.json` |
| `discovery` | `ignored` | `ignored`: `candidates` | `protocol/v1/ipc/valid/discovery-ignored.json`, `protocol/v1/ipc/valid/discovery-ignored-response.json` |
| `discovery` | `pending_locators` | `pending_locators`: `locators` | `protocol/v1/ipc/valid/discovery-pending-locators.json`, `protocol/v1/ipc/valid/discovery-pending-locators-response.json` |
| `discovery` | `confirm_locator`: `key`, `interface`, `address`, `port` | `locator_confirmed` | `protocol/v1/ipc/valid/discovery-confirm-locator.json`, `protocol/v1/ipc/valid/discovery-locator-confirmed.json` |

- `commands` reads the board’s current status; unlike `command`, it never dispatches a write. Use the 32 lowercase hexadecimal digits of the board command ID, without hyphens. Status values are the same as for `result`. An unknown ID returns `invalid_request`.
- `rules` carries rule objects, not JSON strings. Each follows the [rules grammar](#rules-json-and-fixture-index). `revisions` maps rule IDs to canonical decimal revision strings. Use `"0"` to create a rule and the listed revision to update or delete it. A version mismatch or unknown deletion returns `conflict`; invalid references, scenes or writes return `invalid_value`.
- `history` queries durable samples for one 32-digit lowercase hexadecimal capability `target`. Times are unsigned UTC milliseconds. Use `raw`, `1m`, `5m`, `1h`, `hourly` or `daily` and a `limit` of 1–2,000. Each row has only `value` (the observation encoding), `quality` and `ts_utc_ms`. Buckets carry the last sample at the bucket start time. Send `cursor: null` initially, then pass the returned `next_cursor` unchanged until it is `null`. See `protocol/v1/ipc/valid/history-query-next.json` and `protocol/v1/ipc/valid/history-rows-next.json`.
- `instances` list and patch replies always return `id`, `integration`, `name`, `area_id`, `enabled` and `status` (`connected`, `disconnected` or `reauth_required`) per instance. Instance and area IDs are 32 lowercase hex digits. A patch must include at least one of `area_id`, `enabled` or `request_reauthentication`. Omission leaves a field unchanged; `area_id: null` clears the area. The other fields are booleans. See `protocol/v1/ipc/valid/instances-patch-enabled.json` and `protocol/v1/ipc/valid/instances-patched-disabled.json`.
- `rename_device` sets a persistent local display alias for one enrolled `device_id` (32 lowercase hex digits). Only the local owner can request it. It does not change the vendor label, IDs or hardware. Supply the non-empty `expected_epoch` and `expected_name` exactly as shown in the current snapshot; a stale epoch or display name returns `conflict`. The `renamed_device` receipt must match the request ID, device ID and new name.
- The new `name` must contain 1–64 Unicode scalar values with no leading or trailing ASCII space. Reject U+0000–001F, U+007F–009F, U+061C, U+200E, U+200F, U+2028–202E and U+2066–2069. These restrictions do not apply to `expected_name`, which may be a vendor label.

#### Local discovery details

- Both active and ignored candidates require `id`, `integration`, `transport`, `service_type`, `instance_name`, `addresses` and `expires_mono_ms`. Optional fields are `interface`, `port` and `attributes` (a string-to-string map). Only a multi-driver BLE candidate may also carry `integrations` and `driver_selection_required: true`. They must occur together. The list contains 2–8 distinct integration IDs, starting with `integration`; the owner selects the driver. The scan request’s optional `integrations` filter is a separate, nonempty list.
- Only `scan_started` and `candidates` replies may carry the optional `ble` and `history` operational objects. Neither is required and neither is part of an `ignored` or `pending_locators` reply. They are local IPC diagnostics, not fields of `GET /v1/discovery`.
- `ble` requires `enabled`, `scanning`, `active_scan_used`, `selected_adapters`, `reason`, `adapters`, `stats` and `enrollments`. Adapter entries include power, block, scan and retry information; an absent adapter can instead carry only `adapter_id`, `state: "absent"` and `reason: "adapter_absent"`. With no BlueZ host the disabled report uses `reason: "bluez_unavailable"`, empty adapters and `{}` stats. Otherwise `stats` contains the complete named counter set. Adapter, enrollment and counter objects reject unknown fields.
- `history` reports `{"enabled":false}`, `{"enabled":true,"error":"unavailable"}` (see `protocol/v1/ipc/valid/discovery-history-unavailable.json`), or `enabled: true` with all history counts and maintenance timestamps. It does not contain samples.
- `set_ignore` persists suppression by stable identity. Send `ignored: false` to restore. Suppressed candidates are returned only by `ignored`, under the key `candidates`.
- A pending locator requires `key`, `integration`, `identity`, `instance_id` (32 lowercase hex digits), `interface`, `address`, `port` (1–65535), `service_type` and `expires_mono_ms` (board monotonic milliseconds). The board supplies an opaque printable `key` (1–512 bytes encoded as lowercase hexadecimal pairs, at most 1,024 characters). Pass it through unchanged; never construct it from the advertised identity. The old verified endpoint remains in use until the local owner confirms the exact reviewed key, interface, address and port.

## Browser REST operations and fixture index

| Method and path | Request fixture | Response or event fixture | Schema |
|---|---|---|---|
| `GET /v1/session` | none | `protocol/v1/api/valid/session-response.json` | `protocol/v1/schemas/api-responses.schema.json` |
| `GET /v1/snapshot` | none | `protocol/v1/api/valid/snapshot-response.json` | `protocol/v1/schemas/api-responses.schema.json` |
| `GET /v1/events` | `Last-Event-ID` header, or snapshot fallback | `protocol/v1/api/valid/events-delta.json`, `protocol/v1/api/valid/events-command-result.json`, `protocol/v1/api/valid/events-availability.json`, `protocol/v1/api/valid/events-resync.json` | `protocol/v1/schemas/api-responses.schema.json` |
| `POST /v1/commands` | `protocol/v1/api/valid/command-request.json` | `protocol/v1/api/valid/commands-response.json` | `protocol/v1/schemas/command-request.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |
| `GET /v1/commands/{id}` | path `id` | `protocol/v1/api/valid/commands-response.json` | `protocol/v1/schemas/api-responses.schema.json` |
| `GET /v1/history` | `protocol/v1/api/valid/history-query.json` | `protocol/v1/api/valid/history-response.json` | `protocol/v1/schemas/api-query.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |
| `GET /v1/discovery` | none | `protocol/v1/api/valid/discovery-response.json` | `protocol/v1/schemas/api-responses.schema.json` |
| `POST /v1/discovery/scans` | `protocol/v1/api/valid/discovery-scan-request.json` | `protocol/v1/api/valid/discovery-scan-response.json` | `protocol/v1/schemas/api-requests.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |
| `POST /v1/setup` | `protocol/v1/api/valid/setup-request.json` | `protocol/v1/api/valid/setup-response.json`, `protocol/v1/api/valid/setup-typed-form-response.json` | `protocol/v1/schemas/api-requests.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |
| `POST /v1/setup/{id}/steps` | `protocol/v1/api/valid/setup-step-request.json` | `protocol/v1/api/valid/setup-response.json`, `protocol/v1/api/valid/setup-typed-form-response.json` | `protocol/v1/schemas/api-requests.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |
| `DELETE /v1/setup/{id}` | none | `protocol/v1/api/valid/setup-cancel-response.json` | `protocol/v1/schemas/api-responses.schema.json` |
| `POST /v1/discovery/{id}/ignore` | `protocol/v1/api/valid/ignore-request.json` | `protocol/v1/api/valid/ignore-response.json` | `protocol/v1/schemas/api-requests.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |
| `POST /v1/discovery/locators/confirm` | `protocol/v1/api/valid/locator-confirm-request.json` | `protocol/v1/api/valid/locator-confirm-response.json` | `protocol/v1/schemas/api-requests.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |
| `GET /v1/instances` | none | `protocol/v1/api/valid/instances-response.json` | `protocol/v1/schemas/api-responses.schema.json` |
| `PATCH /v1/instances/{id}` | `protocol/v1/api/valid/instance-patch-request.json` | `protocol/v1/api/valid/instance-patch-response.json` | `protocol/v1/schemas/api-requests.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |
| `GET /v1/rules` | none | `protocol/v1/api/valid/rules-response.json` | `protocol/v1/schemas/api-responses.schema.json` |
| `PUT /v1/rules/{id}` | `protocol/v1/api/valid/rule-put-request.json` | `protocol/v1/api/valid/rule-put-response.json` | `protocol/v1/schemas/api-requests.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |
| `DELETE /v1/rules/{id}` | `protocol/v1/api/valid/rule-delete-request.json` | `protocol/v1/api/valid/rule-delete-response.json` | `protocol/v1/schemas/api-requests.schema.json`, `protocol/v1/schemas/api-responses.schema.json` |

`GET /v1/snapshot` returns filtered areas, devices, descriptors, observations, epoch, and revision. `GET /v1/events` carries deltas, command results, and availability. `GET /v1/history` is local-owner by default, bounds results to 2,000 rows, and accepts capability, start, end, resolution, and cursor query fields. `POST /v1/commands` returns 202 plus the command ID after durable board acceptance; if delivery is uncertain it returns the ID and `unknown`.

The [UniFi compatibility example](#unifi-v1-compatibility) uses the `body` of
`protocol/v1/ipc/valid/snapshot-unifi.json` without `snapshot_id`, `part` or
`final` for `GET /v1/snapshot`. The same fixture supplies the browser
descriptors and observations, including the explicit `null` trigger.

`GET /v1/discovery` requires two arrays of the same candidate shape: `candidates` for active suggestions and `ignored` for suppressed candidates. Restore one with `{"ignored":false}` at `POST /v1/discovery/{id}/ignore`. The optional `pending_locators` array contains the same [pending locator objects](#local-discovery-details) as IPC `locators`. These local-only endpoint proposals are not verified addresses.

`POST /v1/discovery/locators/confirm` requires a local owner session and a valid CSRF token. Send only `key`, `interface`, `address` and `port` from the reviewed pending locator. The board confirms that exact tuple; success returns `{"confirmed":true}`. On conflict or invalid value (409 or 422), reload discovery and review the current proposal rather than retrying an expired or mismatched one.

`GET /v1/rules` returns `rules` and a required `revisions` object mapping each rule ID to its current canonical decimal revision string. For `PUT /v1/rules/{id}` and `DELETE /v1/rules/{id}`, send that rule's revision as `expected_revision`; use `"0"` when creating a rule.

### REST error shape and status mapping

All REST failures return the strict body `{code, request_id, message, retryable}`. Messages are sanitized and never contain credentials, raw packets, prompts, or private household data. `request_id` correlates the failure with the request or server-side trace context.

| HTTP status | Meaning | Typical `code` | `retryable` | Fixtures |
|---|---|---|---|---|
| `400` | Invalid input or malformed request | `invalid_request` | `false` | `protocol/v1/api/valid/error-400.json` |
| `401` | Unauthenticated | `unauthenticated` | `false` | `protocol/v1/api/valid/error-401.json` |
| `403` | Denied by policy or grant | `forbidden` | `false` | `protocol/v1/api/valid/error-403.json` |
| `409` | Stale state, reused ID with different content, or revision conflict | `conflict` | `false` | `protocol/v1/api/valid/error-409.json` |
| `422` | Invalid capability value | `invalid_value` | `false` | `protocol/v1/api/valid/error-422.json` |
| `429` | Throttling or rate limit | `rate_limited` | `true` | `protocol/v1/api/valid/error-429.json` |
| `503` | Disconnected or busy | `unavailable` | `true` | `protocol/v1/api/valid/error-503.json` |

If an acknowledgement is lost, query the existing command ID before any new action. Identical retries return the stored result; a reused ID with different content is a conflict.

## Replication frames and fixture index

All replication fixtures validate against `protocol/v1/schemas/replication-frame.schema.json`.

| Kind | Primary direction and purpose | Body shape | Valid fixture |
|---|---|---|---|
| `hello` | board → Space. Announce instance, epoch, and current revision. | `instance_id`, `epoch`, `revision` | `protocol/v1/replication/valid/hello.json` |
| `snapshot_part` | board → Space. Numbered wide snapshot part. | `snapshot_id`, `part`, `epoch`, `revision`, `areas`, `devices`, `descriptors`, `observations` | `protocol/v1/replication/valid/snapshot_part.json` |
| `snapshot_end` | board → Space. Terminal marker for a snapshot sequence. | `snapshot_id`, `epoch`, `revision`, `parts` | `protocol/v1/replication/valid/snapshot_end.json` |
| `delta` | board → Space. Contiguous filtered-stream change since R+1. | `epoch`, `revision`, `changes` | `protocol/v1/replication/valid/delta.json` |
| `ack` | Space → board. Acknowledge receipt through a stream revision. | `epoch`, `revision` | `protocol/v1/replication/valid/ack.json` |
| `resync` | Space → board. Stop writes and resynchronize after a gap or stale epoch. | `reason`, `last_epoch`, `last_revision`; both cursor keys are required, either both populated or both `null` | `protocol/v1/replication/valid/resync.json`, `protocol/v1/replication/valid/resync-reconnect.json` |
| `authorize` | Space → board assertion; board → Space grant or revocation. | `phase` is `assertion`, `grant`, or `revoked` | `protocol/v1/replication/valid/authorize.json`, `protocol/v1/replication/valid/authorize-grant.json`, `protocol/v1/replication/valid/authorize-revoked.json` |
| `command` | Space → board. Constrained remote command with live grant and freshness token. | `grant_id`, `freshness_token`, `command_id`, `target`, `value`, `expected_epoch`, `expected_revision` | `protocol/v1/replication/valid/command.json` |
| `result` | board → Space. Command outcome relayed to the Space. | `command_id`, `status` | `protocol/v1/replication/valid/result.json` |
| `heartbeat` | both directions. Liveness with sender time, epoch, and revision. | `sent_utc_ms`, `epoch`, `revision` | `protocol/v1/replication/valid/heartbeat.json` |

`hello.instance_id` is opaque. A board that persists the current export
policy uses `home-projection-v1-` followed by 32 lowercase hexadecimal digits.
The ID survives ordinary restarts, not a change of export scope. A legacy ID
cannot establish continuity across epochs. `epoch` is still random on each
boot and scope change. Only read-only history may be rebound after a new
complete snapshot; the ID is never a cursor or control grant.

For optional chart publication the connector offers `X-Home-History-Audience: 1`
alongside the history and series headers on the authenticated WSS upgrade.
The Space responds with one opaque, unpadded base64url SHA-256 tag for its
viewer policy and configured series. It is an equality check, not a credential.
Without matching opt-ins and a valid tag, live replication continues without
history publication. The tag is not included in browser responses or chart rows.

`protocol/v1/replication/valid/snapshot_part.json` illustrates a projection with
both UniFi channels opted in. Network (`network_identifiers`) and Protect
(`occupancy`) are independently excluded by default, including availability.
When enabled, opaque device IDs and generic labels replace vendor identifiers
and local names. The seven descriptors remain read-only.

Remote authorization starts disabled. A local owner enables specific targets and permitted values. A board-issued single-use challenge is bound to connection, principal, credential, policy version, scope, and expiry. The board issues a scoped 15-minute control grant and a short-lived freshness token with a maximum validity of 10 s. The board checks target, value, revision, grant, expiry, and durable command IDs independently before dispatch. Reused command IDs fetch existing outcomes without repeating effects.

## Rules JSON and fixture index

Rules use the versioned JSON representation from §6. The schema is `protocol/v1/schemas/rules.schema.json`; valid fixtures are `hall-evening.json` (the §6 hallway example), `hall-schedule.json` (local schedule plus time window), `elapsed-timer.json` and `elapsed-becomes.json` (elapsed-duration triggers) and `night-scene-timer.json` (scene, named timer and release block), all under `protocol/v1/rules/valid/`.

Strict grammar and bounds (v1):

- Top-level fields are exactly `v` (`1`), `id`, `when`, optional `if`, `then` and optional `release`. Rule and capability IDs are 1–64 characters matching `^[A-Za-z0-9][A-Za-z0-9._:-]*$`. Documents are capped at 64 KiB, JSON nesting at 16, conditions at 64 and actions at 64; scenes contain 1–16 steps and `for_s`/`after_s` are 1–604800 seconds (seven days). There are no user-supplied scripts.
- `when` is exactly one of:
  - observation edge `{"cap": id, "becomes": value}` or `{"cap": id, "equals": value}`. Both fire when a fresh observation transitions the capability into the given value. Initial inventory, restored state and stale observations never produce an edge. `equals` is the form accepted by the shared §6 grammar.
  - elapsed duration `{"cap": id, "equals"|"becomes": value, "for_s": seconds}`. With `equals`, a fresh observation reporting the value starts a timer; with `becomes`, the timer starts only on a fresh transition into the value. It fires once if the capability still equals the value and remains fresh continuously for `for_s` seconds. Fresh changes cancel it and stale input never counts as absence.
  - local time schedule `{"schedule": {"time": "HH:MM", "days": [...], "timezone": "Europe/Paris"}}`. `time` is strict zero-padded `HH:MM`; `days` is an optional unique subset of `mon..sun` (default all days); `timezone` is optional and v1 accepts only `Europe/Paris` (the default). A schedule fires at most once per local occurrence. Nonexistent local times on spring-forward DST days are skipped. On clock rollback (including the repeated local hour on fall-back DST days) the same local occurrence key does not fire again.
- `if` contains bounded typed comparisons `{"cap": id, "equals"|"lt"|"lte"|"gt"|"gte": value}` (ordering operators require an integer capability and integer threshold; `equals` works for any compatible typed value) and local time windows `{"window": {"start": "HH:MM", "end": "HH:MM", "days": [...], "timezone": "Europe/Paris"}}`. Windows are `[start, end)` in local time. Equal endpoints are invalid. An earlier `end` wraps past midnight and day membership applies to the local day on which the window started. Conditions are re-evaluated before any elapsed-duration trigger or named timer action fires; release timers recheck the release trigger freshness and rule ownership; stale or missing inputs fail closed.
- Actions in `then` are bounded and exactly one of `{"cap": id, "set": value}` (absolute capability write), `{"scene": scene_id}` (activate a known bounded scene; each step is executed independently and individual action results are returned) or `{"timer": {"name": id, "after_s": seconds, "then": [set/scene actions]}}` (schedule a named, cancellable timer; scheduling the same name again replaces the pending timer, and all rule conditions are rechecked before it fires). `release.then` and `timer.then` accept only set and scene actions; nested timers are rejected.
- `release` carries `when` (observation edge or elapsed-duration trigger; schedule triggers are rejected in release) and `then`. A release starts only after this rule changed the target capability and owns it. Fresh motion cancels a pending release timer even if the light now raises illuminance above the trigger threshold. A manual intervention (an accepted local/remote human command through the shared command pipeline, or an explicit runtime hook) cancels rule ownership and any pending release. Stale occupancy cannot count as absence.
- References are validated on save: capabilities must exist and values must be compatible with their capability kinds, action targets must be writable, scene references must exist with valid bounded steps, and rule IDs are unique with optimistic concurrency (version `"0"` creates; a conflict otherwise). Rule storage, timer storage and overrides use the persistence records `RuleRecord`, `TimerRecord` and `OverrideRecord` from §9.
- Equipment protections and local restrictions from policy always win for simultaneous actions; an explicit manual override takes precedence ahead of rules and suppresses matching rule actions. AI proposals have no independent priority.
- Persisted timers store UTC deadlines and use monotonic waits while live; after a restart missed physical actions are skipped by default (`restart_behavior = skip_missed`) and schedules prime their current occurrence without replaying missed occurrences. Rule decisions and actions record rule ID, trigger/cause/event/correlation IDs, timestamps and outcomes for storage and explanation; decision/action history is bounded.
- Rules stored through REST carry their own `id` and `v`; REST concurrency uses `expected_revision` separately. Rust `home-http` and the TypeScript UI must be updated to validate the new trigger/condition/action variants and fixtures in the same integration change; the Zig engine and these fixtures are the shared reference contract.

## Invalid fixture rules

Every invalid fixture violates exactly one documented rejection rule. Each is derived from a valid fixture and changes only the named rule. Duplicate JSON key fixtures are syntactically valid JSON but must be rejected by the JSON parser before schema validation; parsers that silently keep the last duplicate are incorrect.

### Board IPC invalid fixtures

| Fixture | Rejected rule |
|---|---|
| `protocol/v1/ipc/invalid/bad-envelope-kind.json` | Bad envelope kind: `kind` is not one of the documented IPC kinds. |
| `protocol/v1/ipc/invalid/commands-status-bad-id.json` | The status lookup requires a lowercase hexadecimal command ID. |
| `protocol/v1/ipc/invalid/commands-status-unknown-action.json` | `cancel` is not a supported command lookup action. |
| `protocol/v1/ipc/invalid/commands-status-unknown-field.json` | A caller may not supply a `principal` in a status lookup. |
| `protocol/v1/ipc/invalid/commands-status-unknown-status.json` | `pending` is not a command status. |
| `protocol/v1/ipc/invalid/descriptor-missing-device-id.json` | Snapshot descriptor omits its required `device_id`. |
| `protocol/v1/ipc/invalid/discovery-candidates-unknown-counter.json` | `ble.stats` includes an unknown counter. |
| `protocol/v1/ipc/invalid/discovery-confirm-locator-bad-port.json` | The confirmation port exceeds 65535. |
| `protocol/v1/ipc/invalid/discovery-confirm-locator-odd-key.json` | The confirmation key has an incomplete hexadecimal byte. |
| `protocol/v1/ipc/invalid/discovery-duplicate-integrations.json` | A multi-driver BLE candidate repeats an integration ID. |
| `protocol/v1/ipc/invalid/discovery-history-wrong-type.json` | The history counter `raw_rows` is a string instead of an integer. |
| `protocol/v1/ipc/invalid/discovery-ignore-result-missing-id.json` | The ignore result omits `candidate_id`. |
| `protocol/v1/ipc/invalid/discovery-ignored-bad-candidate.json` | An ignored candidate omits its required `addresses` array. |
| `protocol/v1/ipc/invalid/discovery-ignored-extra-status.json` | Operational status is not allowed on an `ignored` reply. |
| `protocol/v1/ipc/invalid/discovery-locator-confirmed-extra-field.json` | The acknowledgment carries `key` instead of just `action`. |
| `protocol/v1/ipc/invalid/discovery-missing-driver-selection.json` | A multi-driver BLE candidate omits `driver_selection_required`. |
| `protocol/v1/ipc/invalid/discovery-pending-locators-bad-instance.json` | A pending locator has a non-hexadecimal `instance_id`. |
| `protocol/v1/ipc/invalid/discovery-pending-locators-missing-identity.json` | A pending locator omits its required `identity`. |
| `protocol/v1/ipc/invalid/discovery-pending-locators-uppercase-key.json` | The locator key uses uppercase hexadecimal digits. |
| `protocol/v1/ipc/invalid/discovery-scan-unknown-ble-field.json` | The optional `ble` object contains an unknown field. |
| `protocol/v1/ipc/invalid/discovery-set-ignore-wrong-type.json` | `ignored` is a string instead of a boolean. |
| `protocol/v1/ipc/invalid/duplicate-json-keys.json` | Duplicate JSON keys in an object. |
| `protocol/v1/ipc/invalid/empty-request-id.json` | Empty `request_id`. |
| `protocol/v1/ipc/invalid/history-query-bad-target.json` | `target` is not a 32-digit lowercase hexadecimal capability ID. |
| `protocol/v1/ipc/invalid/history-query-limit.json` | The requested page size exceeds 2,000 rows. |
| `protocol/v1/ipc/invalid/history-query-missing-cursor.json` | The first page omits the required `cursor` instead of sending `null`. |
| `protocol/v1/ipc/invalid/history-query-unknown-resolution.json` | `15m` is not an allowed resolution. |
| `protocol/v1/ipc/invalid/history-rows-bad-quality.json` | A row contains the unknown quality `offline`. |
| `protocol/v1/ipc/invalid/history-rows-bad-rgb.json` | A row contains an RGB component above 255. |
| `protocol/v1/ipc/invalid/history-rows-negative-time.json` | A row has a negative `ts_utc_ms`. |
| `protocol/v1/ipc/invalid/i64-overflow.json` | 64-bit revision decimal string exceeds signed 64-bit maximum. |
| `protocol/v1/ipc/invalid/instances-list-bad-status.json` | An instance has unsupported status `offline`. |
| `protocol/v1/ipc/invalid/instances-patch-bad-area.json` | `patch.area_id` is neither `null` nor a 32-digit lowercase hexadecimal ID. |
| `protocol/v1/ipc/invalid/instances-patch-bad-id.json` | `instance_id` is not a 32-digit lowercase hexadecimal ID. |
| `protocol/v1/ipc/invalid/instances-patch-empty.json` | The patch contains no change. |
| `protocol/v1/ipc/invalid/instances-patch-unknown-field.json` | `status` is not a writable patch field. |
| `protocol/v1/ipc/invalid/instances-patched-missing-area.json` | The updated instance omits the required nullable `area_id`. |
| `protocol/v1/ipc/invalid/instances-rename-device-invalid-name.json` | The new alias contains a line feed (U+000A). |
| `protocol/v1/ipc/invalid/missing-required-field.json` | Missing required snapshot body field `epoch`. |
| `protocol/v1/ipc/invalid/observation-missing-device-id.json` | Snapshot observation omits its required `device_id`. |
| `protocol/v1/ipc/invalid/revision-as-number.json` | Revision encoded as a JSON number instead of a decimal string. |
| `protocol/v1/ipc/invalid/rules-delete-false.json` | A successful delete response must carry `deleted: true`. |
| `protocol/v1/ipc/invalid/rules-delete-missing-id.json` | The delete request omits `rule_id`. |
| `protocol/v1/ipc/invalid/rules-list-bad-revision.json` | A revision in the list map has a leading zero. |
| `protocol/v1/ipc/invalid/rules-list-missing-revisions.json` | The rule list response omits the required `revisions` map. |
| `protocol/v1/ipc/invalid/rules-put-mixed-revisions.json` | A put response also supplies the request-only `expected_revision`. |
| `protocol/v1/ipc/invalid/rules-put-numeric-revision.json` | `expected_revision` is a number instead of a canonical decimal string. |
| `protocol/v1/ipc/invalid/rules-put-unknown-action-field.json` | The embedded rule adds an unknown `toggle` field to a set action. |
| `protocol/v1/ipc/invalid/setup-string-option.json` | A typed form option is a bare label instead of a `{value, label}` object. |
| `protocol/v1/ipc/invalid/snapshot-unifi-duplicate-enum.json` | The `wan_status` descriptor repeats `up` in `enum_values`; symbols must be unique. |
| `protocol/v1/ipc/invalid/snapshot-unifi-empty-unit.json` | The `link_speed` descriptor has an empty `unit`. |
| `protocol/v1/ipc/invalid/snapshot-unifi-unknown-kind.json` | `recording_status` is not a descriptor kind; the approved kind is `recording_state`. |
| `protocol/v1/ipc/invalid/snapshot-unifi-wrong-type.json` | The `client_count` observation wraps its integer in an object; objects are not capability values. |
| `protocol/v1/ipc/invalid/temperature-not-in-tenths.json` | Temperature value is fractional instead of integer tenths of a degree Celsius. |
| `protocol/v1/ipc/invalid/traceparent-zero-trace-id.json` | The trace ID in `traceparent` is all zero. |
| `protocol/v1/ipc/invalid/unknown-command-field.json` | Unknown field in a command body. |
| `protocol/v1/ipc/invalid/unknown-envelope-field.json` | Unknown field in the IPC envelope. |
| `protocol/v1/ipc/invalid/v-not-1.json` | Protocol version is not `1`. |
| `protocol/v1/ipc/invalid/wrong-type.json` | Wrong body field type: snapshot `final` is a string instead of boolean. |
| `protocol/v1/ipc/invalid/remote-non-string-action.json` | A non-string `action` must not be discarded to reinterpret the body as a valid `ok` response. |
| `protocol/v1/ipc/invalid/remote-unknown-action.json` | Unknown action in a remote request body. |
| `protocol/v1/ipc/invalid/remote-unknown-field.json` | Unknown field in a remote request body. |
| `protocol/v1/ipc/invalid/remote-missing-field.json` | Missing required remote request field `enabled`. |
| `protocol/v1/ipc/invalid/remote-wrong-type.json` | Wrong remote request field type: `engage` is a string instead of boolean. |
| `protocol/v1/ipc/invalid/remote-bad-value.json` | Malformed allowed value in a remote target entry. |
| `protocol/v1/ipc/invalid/remote-empty-scope.json` | Empty authorization scope array. |
| `protocol/v1/ipc/invalid/remote-duplicate-scope.json` | Duplicate authorization scope target. |
| `protocol/v1/ipc/invalid/remote-bad-fingerprint.json` | Malformed credential fingerprint. |
| `protocol/v1/ipc/invalid/remote-bad-challenge-id.json` | Noncanonical challenge identifier. |
| `protocol/v1/ipc/invalid/remote-missing-action.json` | Missing required remote target field `target` in a request body. |

### Browser REST invalid fixtures

| Fixture | Rejected rule |
|---|---|
| `protocol/v1/api/invalid/duplicate-json-keys.json` | Duplicate JSON keys in a command request object. |
| `protocol/v1/api/invalid/i64-overflow.json` | 64-bit revision decimal string exceeds signed 64-bit maximum. |
| `protocol/v1/api/invalid/ignore-wrong-type.json` | Discovery ignore `ignored` is a string instead of a boolean. |
| `protocol/v1/api/invalid/instance-patch-unknown-field.json` | Instance patch contains the unknown field `status`. |
| `protocol/v1/api/invalid/instance-patch-wrong-type.json` | Instance patch `enabled` is a string instead of a boolean. |
| `protocol/v1/api/invalid/locator-confirm-bad-port.json` | The confirmation port is zero instead of 1–65535. |
| `protocol/v1/api/invalid/locator-confirm-control-key.json` | The opaque key contains a control character. |
| `protocol/v1/api/invalid/locator-confirm-empty-key.json` | The locator key is empty. |
| `protocol/v1/api/invalid/locator-confirm-response-false.json` | The success response must have `confirmed: true`. |
| `protocol/v1/api/invalid/locator-confirm-unknown-field.json` | `identity` is not a confirmation request field. |
| `protocol/v1/api/invalid/locator-confirm-wrong-type.json` | The confirmation port is a string instead of an integer. |
| `protocol/v1/api/invalid/missing-required-field.json` | Missing required command field `expected_epoch`. |
| `protocol/v1/api/invalid/revision-as-number.json` | Revision encoded as a JSON number instead of a decimal string. |
| `protocol/v1/api/invalid/rule-delete-unknown-field.json` | Rule DELETE contains the unknown field `force`. |
| `protocol/v1/api/invalid/rule-delete-wrong-type.json` | Rule DELETE `expected_revision` is a number instead of a decimal string. |
| `protocol/v1/api/invalid/rule-put-unknown-field.json` | Rule PUT contains the unknown field `force`. |
| `protocol/v1/api/invalid/rule-put-wrong-type.json` | Rule PUT `expected_revision` is a number instead of a decimal string. |
| `protocol/v1/api/invalid/setup-unknown-field.json` | Setup start contains the unknown field `owner`. |
| `protocol/v1/api/invalid/setup-wrong-type.json` | Setup start `candidate_id` is a number instead of a string. |
| `protocol/v1/api/invalid/setup-step-unknown-field.json` | Setup confirmation input contains the unknown field `force`. |
| `protocol/v1/api/invalid/setup-step-wrong-type.json` | Setup confirmation `confirmed` is a string instead of a boolean. |
| `protocol/v1/api/invalid/temperature-not-in-tenths.json` | Temperature value is fractional instead of integer tenths of a degree Celsius. |
| `protocol/v1/api/invalid/unknown-command-field.json` | Unknown field in a command request. |
| `protocol/v1/api/invalid/unknown-request-field.json` | Discovery ignore contains the unknown field `device_id`. |
| `protocol/v1/api/invalid/wrong-type.json` | Wrong command field type: `command_id` is a number instead of a string. |

### Replication invalid fixtures

| Fixture | Rejected rule |
|---|---|
| `protocol/v1/replication/invalid/authorize-bad-challenge-id.json` | Assertion `challenge_id` is empty. |
| `protocol/v1/replication/invalid/authorize-bad-challenge-id-hex.json` | Assertion `challenge_id` is not 32 lowercase hexadecimal characters. |
| `protocol/v1/replication/invalid/authorize-bad-freshness-expiry.json` | Grant `freshness_expires_utc_ms` is a string instead of an integer. |
| `protocol/v1/replication/invalid/authorize-bad-freshness-token.json` | Grant `freshness_token` is empty. |
| `protocol/v1/replication/invalid/authorize-bad-freshness-token-hex.json` | Grant `freshness_token` is not 32 lowercase hexadecimal characters. |
| `protocol/v1/replication/invalid/authorize-bad-grant-expiry.json` | Grant `expires_utc_ms` is negative. |
| `protocol/v1/replication/invalid/authorize-bad-grant-id.json` | Grant `grant_id` is empty. |
| `protocol/v1/replication/invalid/authorize-bad-grant-id-hex.json` | Grant `grant_id` is not 32 lowercase hexadecimal characters. |
| `protocol/v1/replication/invalid/authorize-bad-revoke-reason.json` | Revocation `reason` is not a supported reason. |
| `protocol/v1/replication/invalid/authorize-duplicate-scope.json` | Grant `scope` contains a duplicate target. |
| `protocol/v1/replication/invalid/authorize-empty-scope.json` | Grant `scope` contains no targets. |
| `protocol/v1/replication/invalid/authorize-missing-scope.json` | Grant omits the required `scope` array. |
| `protocol/v1/replication/invalid/authorize-unknown-phase.json` | Unknown authorization `phase`. |
| `protocol/v1/replication/invalid/bad-envelope-kind.json` | Bad envelope kind: IPC-only `snapshot` is not a replication frame kind. |
| `protocol/v1/replication/invalid/command-bad-freshness-token.json` | Command `freshness_token` is not 32 lowercase hexadecimal characters. |
| `protocol/v1/replication/invalid/command-bad-grant-id.json` | Command `grant_id` is not 32 lowercase hexadecimal characters. |
| `protocol/v1/replication/invalid/duplicate-json-keys.json` | Duplicate JSON keys in a frame body object. |
| `protocol/v1/replication/invalid/empty-request-id.json` | Empty `request_id`. |
| `protocol/v1/replication/invalid/i64-overflow.json` | 64-bit revision decimal string exceeds signed 64-bit maximum. |
| `protocol/v1/replication/invalid/missing-required-field.json` | Missing required delta body field `revision`. |
| `protocol/v1/replication/invalid/resync-missing-epoch.json` | Resync omits `last_epoch`. |
| `protocol/v1/replication/invalid/resync-missing-revision.json` | Resync omits `last_revision`. |
| `protocol/v1/replication/invalid/resync-null-epoch.json` | Resync supplies `last_revision` with a null `last_epoch`. |
| `protocol/v1/replication/invalid/resync-null-revision.json` | Resync supplies `last_epoch` with a null `last_revision`. |
| `protocol/v1/replication/invalid/revision-as-number.json` | Revision encoded as a JSON number instead of a decimal string. |
| `protocol/v1/replication/invalid/temperature-not-in-tenths.json` | Temperature value is fractional instead of integer tenths of a degree Celsius. |
| `protocol/v1/replication/invalid/unknown-frame-field.json` | Unknown field in a frame body. |
| `protocol/v1/replication/invalid/v-not-1.json` | Protocol version is not `1`. |
| `protocol/v1/replication/invalid/wrong-type.json` | Wrong frame field type: heartbeat `sent_utc_ms` is a string instead of an integer. |

### Rules invalid fixtures

| Fixture | Rejected rule |
|---|---|
| `protocol/v1/rules/invalid/duplicate-json-keys.json` | Duplicate JSON keys in a rule object. |
| `protocol/v1/rules/invalid/empty-days.json` | Schedule `days` array is empty instead of 1–7 unique weekdays. |
| `protocol/v1/rules/invalid/invalid-for-s.json` | Elapsed duration `for_s` is `0` instead of a positive bounded duration. |
| `protocol/v1/rules/invalid/invalid-minute-tens.json` | Schedule time `18:/0` contains a non-digit in the minute tens position. |
| `protocol/v1/rules/invalid/invalid-scene-action.json` | Scene action contains an unknown extra field (`cap` alongside `scene`). |
| `protocol/v1/rules/invalid/invalid-time-format.json` | Schedule time `7:30` is not strict zero-padded `HH:MM`. |
| `protocol/v1/rules/invalid/invalid-timer-action.json` | Timer action `after_s` is `0` instead of a positive bounded duration. |
| `protocol/v1/rules/invalid/invalid-weekday.json` | Schedule `days` contains unknown weekday `funday`. |
| `protocol/v1/rules/invalid/missing-required-field.json` | Missing required top-level rule field `then`. |
| `protocol/v1/rules/invalid/temperature-not-in-tenths.json` | Temperature threshold is fractional instead of integer tenths of a degree Celsius. |
| `protocol/v1/rules/invalid/two-condition-ops.json` | Condition `if` contains two comparison operators (`lt` and `gt`). |
| `protocol/v1/rules/invalid/unknown-action-field.json` | Unknown field in a rule action. |
| `protocol/v1/rules/invalid/unknown-condition-field.json` | Unknown field in a rule condition. |
| `protocol/v1/rules/invalid/unknown-release-field.json` | Unknown field in a rule release block. |
| `protocol/v1/rules/invalid/unknown-rule-field.json` | Unknown top-level rule field. |
| `protocol/v1/rules/invalid/unknown-timezone.json` | Unsupported timezone `UTC` instead of `Europe/Paris`. |
| `protocol/v1/rules/invalid/unknown-trigger-field.json` | Unknown field in a rule trigger. |
| `protocol/v1/rules/invalid/v-not-1.json` | Rules protocol version is not `1`. |
| `protocol/v1/rules/invalid/window-equal.json` | Time window `start` and `end` are both `18:30`. |
| `protocol/v1/rules/invalid/wrong-type.json` | Wrong rule field type: `if` is an object instead of an array. |

### Oversized body rule

The oversized-body rule has no fixture because a representative fixture would be hundreds of KiB and would obscure the contract. It is documented here and enforced by the framing layer before JSON parsing:

- Board IPC length prefix greater than 256 KiB is rejected before allocation.
- A replication `command` frame larger than 8 KiB is rejected before dispatch.
- Snapshot and general replication frames larger than 256 KiB are rejected.
- HTTP request bodies are bounded by the server payload budget before parsing; oversized requests are rejected before allocation or schema processing. This protocol does not introduce a separate REST error status beyond the §7 mapping.

## Consumer requirements

### Rust

- Validate every request body, response fixture, event fixture, and error body with strict schemas.
- Reject duplicate JSON keys at the parser boundary; the default last-value-wins behavior is not acceptable for this protocol.
- Preserve 64-bit revisions as decimal strings and enforce the canonical range before converting to internal integer types.
- Map REST failures to the documented status codes and `{code, request_id, message, retryable}` body.
- Enforce 8 KiB replication command limits and 256 KiB snapshot/general limits before allocation.

### Zig

- `homed` serializes and validates the same envelope, body, unit, revision, and error contracts.
- Reject duplicate JSON keys and malformed frames at the transport boundary; close malformed IPC streams.
- Use explicit unit conversion and range checks at driver boundaries; never reinterpret temperatures, percentages, energy, or revisions implicitly.
- Reject remote command frames without a live grant and current freshness token.

### TypeScript

- Keep network code behind a typed client and use the shared fixture implementation for request, event, and error shapes.
- Reject duplicate JSON keys and non-integer JSON numbers for integer fields; never coerce floats into temperature or percentage values.
- Treat revisions as strings and never convert them to JavaScript numbers before validation.
- Render stale snapshots as view-only, show last observation time, and preserve explicit pending indicators.

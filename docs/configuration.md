# Configuration

Service configuration is explicit and file/environment based. Instances can
also be added through local owner setup. There is no default password, dynamic
plugin mechanism or user-editable global switch. CLI flags override environment
variables; both are listed below.

## homed command line

`zig-out/bin/homed --help` is the authoritative reference. Summary:

| Flag | Environment | Default | Purpose |
|---|---|---|---|
| `--socket-dir PATH` | `HOME_SOCKET_DIR` | `/run/homed` | Unix socket directory (`local.sock`, `remote.sock`), mode 0750, sockets 0660. |
| `--db PATH` | `HOME_DB` | `homed.db` | SQLite database. |
| `--config PATH` | `HOME_CONFIG` | none | JSON array of integration instances. |
| `--secrets PATH` | `HOME_SECRETS` | `<db>.secrets` | Scoped secret file, mode 0600. |
| `--local-peer-uid N` | — | only homed's own UID | Additional UID allowed on `local.sock` (repeatable). |
| `--remote-peer-uid N` | — | only homed's own UID | Additional UID allowed on `remote.sock` (repeatable). |
| `--simulator` | `HOME_SIMULATOR=1` | off | Deterministic in-process simulator transport. |
| `--simulator-state PATH` | `HOME_SIMULATOR=1` + `HOME_SIMULATOR_STATE` | none | Simulator state file (enables the simulator). |
| `--discovery-announcements PATH` | `HOME_DISCOVERY_ANNOUNCEMENTS` | none | Simulation-only mDNS announcement file. |
| `--interface NAME` | `HOME_INTERFACES` (comma-separated) | `eth0` | Discovery interface (repeatable). |
| `--ble-adapter NAME` | `HOME_BLE_ADAPTERS` | `hci0` | BLE adapter to scan/enroll (repeatable). |
| `--ble-scan-transport VALUE` | `HOME_BLE_SCAN_TRANSPORT` | `le` | BlueZ discovery transport. |
| `--ble-passive-scan` | `HOME_BLE_PASSIVE_SCAN=1` | off | Request passive-only scanning. |
| `--simulate-bluez PATH` | `HOME_SIMULATE_BLUEZ` | none | Simulation-only file-driven BlueZ fixture/control file. |
| `--refresh-ms N` | `HOME_REFRESH_MS` | `5000` | Scheduled refresh interval. |
| `--reconcile-ms N` | `HOME_RECONCILE_MS` | `900000` | Inventory reconcile interval (15 min). |
| `--rules PATH` | `HOME_RULES` | none | Rules/scenes/overrides file. |
| `--sim-clock PATH` | `HOME_SIM_CLOCK` | none | Simulation-only `{"mono_ms":N,"utc_ms":N}` clock file. |
| `--sim-stimulus PATH` | `HOME_SIM_STIMULUS` | none | Simulation-only capability stimulus file. |
| `--history-summary-ms N` | `HOME_HISTORY_SUMMARY_MS` | `3600000` | History summary build interval (0 disables). |
| `--history-purge-ms N` | `HOME_HISTORY_PURGE_MS` | `86400000` | History purge interval (0 disables). Restarts preserve the schedule. Overdue work starts on the next tick; retries and further background batches are scheduled after 1 second or the interval, whichever is shorter. |
| `--remote-origin URL` | `HOME_REMOTE_ORIGIN` | none | Expected remote WebAuthn origin for local enrollment. |
| `--remote-rp-id HOST` | `HOME_REMOTE_RP_ID` | none | Expected remote WebAuthn RP ID for local enrollment. |
| `--transport-socket PATH` | `HOME_TRANSPORT_SOCKET` | `/run/home-http-transport/transport.sock` | Unix socket of `home-http transport` for device HTTP/TLS and SmartThings CoAP/DTLS. Ignored when simulator transport is active. |
| `--archive-*` | `HOME_ARCHIVE_*` | see below | Cold archive spool/export/dataset/ops options. |
| `--ai-*` | `HOME_AI_*` | see below | Local inference options. |

Subcommands (the connected assistant requires running services):

```text
homed explain --db PATH [--rule ID] [--correlation ID] [--event ID]
homed agent [--cpu | --hexagon | --hexagon-int8] [--hexagon-sleep] [--max-tokens N]
homed agent --connect [--privileged]
homed ai explain|propose|draft-rule|status ...
homed archive delete --path P --owner O --reason R --bucket B [...]
```

### Local LFM3 chat

Run `sudo -u homed /opt/home/bin/homed agent --connect` on the board for
**read-only** access. The local CLI checks the controller and
[resident Hexagon assistant](systemd.md#resident-lfm3-omni-assistant) before
opening a session. The first household lookup in a question fetches a fresh
snapshot. The CLI can look up measurements, history, events, command outcomes,
areas, device health and rules. Only selected facts go to the model. The CLI uses `/run/homed/local.sock`
and reads history and audit records from `/var/lib/home/homed.db` without
opening a writer. The model only serves `/run/homed-assistant/agent.sock`.
Missing services do not trigger another model or a CPU fallback.

Every question goes to LFM3 with the same set of native function definitions
for the session, regardless of language. Try “Which tools do you support?”,
“À quels outils as-tu accès ?” or “Welche Geräte sind offline?”. LFM3
selects a function or replies without a lookup, for example to clarify
an ambiguous request. `list_tools` shows the complete, permission-filtered
list without reading household data. The CLI displays the names directly;
the model can summarize them in your language. The CLI checks each call
and sends read results back to the model separately from your question.

For the exact list without inference, use `/capabilities` (English) or
`/capabilities fr` (French). These are display languages, not a restriction
on the languages you can use with the model.
For exact data, use `/entities [query]`, `/metrics [query]`, `/events`,
`/areas`, `/commands`, `/rules` or `/health`. `/tools` shows the available
tool schemas; `/tool NAME {arguments}` invokes one directly. For example:

```text
/tool search_entities {"query":"temperature","offset":0}
/tool get_state {"target":"e1"}
/tool query_history {"target":"e1","window":"yesterday","resolution":"hourly"}
/tool explain_event {"event_id":42}
```

`e1` is an example label within a snapshot. Prefer the public `id` from
`/entities` across turns. Use the returned offsets or cursors for more data.
`today` and `yesterday` follow Europe/Paris time. A question can make up to
four read calls. If the model repeats a lookup, exceeds that limit or sends
a malformed tool request after a lookup, the terminal shows the results
already obtained. The CLI never repairs, partially executes or retries a
malformed call. Plain text and JSON examples cannot make changes.
A model reply is advice, not a controller receipt.

For session-scoped owner access, run
`sudo -u homed /opt/home/bin/homed agent --connect --privileged` in a foreground
terminal. Ask for an absolute change such as “Set the office lamp to 40%”,
or ask to create, replace or delete an automation. Direct `propose_action`
and `propose_automation` requests use **public IDs**, not short labels.
Read the exact targets, values and full rule changes. Type `/confirm CODE`
using the displayed single-use code within 30 seconds, or `/cancel`. A new
request, `/clear`, disconnect or a wrong code discards the review. Privilege
expires after 15 minutes; redirected input or output cannot approve changes.
The CLI checks for conflicts again before submitting to normal controller
policy. A batch of up to eight commands is not atomic. After an uncertain
result, check `/commands`, `/tool get_command_status {"command_id":"..."}` or
`/rules` rather than repeating the request. `submitted` is not `confirmed`.

To set a device's display name in the privileged terminal, find it with
`/entities` and copy the full `id` of one of its capabilities (not `e1`).
Enter `/rename <id> Reading lamp`, replacing `<id>` and the example name.
Spaces are allowed; leave off the quotes. Check the current name, capability
ID, kind and new name, then type `/confirm CODE`. This direct command skips
the model. The controller saves the name for all capabilities of that device,
even when it is offline. It does not change IDs or send a command to the
hardware. If the reply is lost, check `/entities <id>` before trying again.

For standalone chat, run `homed agent` as the user with access to the model
files. `zig build` installs `homed` and `omni-infer` together; keep them side
by side. Standalone chat and raw `omni-infer --connect` have no home tools.

The default model directory is `$XDG_DATA_HOME/home/ai-models/lfm3-omni`
(normally `~/.local/share/home/ai-models/lfm3-omni`). Provision
`backbone/LFM3-Omni-2B-Q4_0.gguf` and `base/tokenizer.json` there, or set
`HOME_LFM3_BACKBONE` and `HOME_LFM3_TOKENIZER` to the pinned local files.
The worker also accepts the pinned Q8_0 backbone. It never downloads weights.
Chat defaults to [Hexagon INT8 prefill](hexagon.md#build-and-run) without
CPU fallback. Use `homed agent --hexagon` for FP16 prefill or
`homed agent --cpu` for CPU-only chat. Both Hexagon modes decode in FP16.
With the standard `bin/` and `lib/` layout the launcher finds the matching
DSP library automatically, unless `DSP_LIBRARY_PATH` is set explicitly.

Enter one prompt per line. Use `/help` for commands and `/exit` or Ctrl+D to
quit. No history file is written. Connected home chat uses the prior short
question (up to 512 bytes) to select the first tool for a follow-up. It
answers from the current question and fresh results, not old readings.
Home questions are limited to 2 KiB. `/clear` forgets the conversation.
Standalone chat retains turns within the 4096-token context plus reply
budget (`--max-tokens`, default 128, range 1–4096). Its input line limit
is 16 KiB. With piped input, only
replies are printed on stdout.

## Instance configuration (`--config`)

JSON array. Each object seeds or updates one instance; instances persisted in
SQLite that are absent from the file keep their stored configuration:

```json
[
  {
    "integration": "hue",
    "external_id": "001788fffe123456",
    "endpoint": "192.0.2.10",
    "port": 443,
    "secret_scope": "hue",
    "secret_key": "clip_v2",
    "settings": {"bridgeid": "001788fffe123456"}
  }
]
```

- `integration` must match a compiled driver ID.
- `endpoint`/`port` are the verified locator; a manual entry accepts a host and
  allowed port for one selected driver, never an arbitrary URL or script.
- `secret_scope`/`secret_key` must be present together. SQLite stores only the
  `scope:key` reference; the value lives in the secret file or the environment.
- `settings` is driver-specific JSON (for example `bridgeid`); it is validated
  by the driver, never by the core.

A Shelly energy meter is configured without a secret reference:

```json
[
  {
    "integration": "shelly",
    "external_id": "shellyproem50-001122334455",
    "endpoint": "192.0.2.40",
    "port": 80,
    "settings": {
      "local_opt_in": true,
      "app": "ProEM",
      "model": "SPEM-002CEBEU50"
    }
  }
]
```

- Shelly setup supports `_shelly._tcp.local.` Gen2–Gen9 energy-meter discovery
  or a manual host; both accept only local plain HTTP on port 80 and require
  explicit `local_opt_in: true`. Persisted `settings` accept only
  `local_opt_in`, optional `app` (an energy-meter app such as `ProEM`) and
  optional `model`, and reject unknown or duplicate fields.
- The Shelly driver is read-only: it sends only unauthenticated HTTP GETs for
  `Shelly.GetDeviceInfo` and `Shelly.GetStatus`, never headers, TLS or writes,
  and fails closed if the device reports `auth_en=true` or returns 401/403.
- `power_flow` is signed net active power (W); `energy` is forward cumulative
  Wh; `energy_returned` is exported/resold cumulative Wh. Channel roles
  (solar/grid/consumption/reselling) are not auto-assigned and depend on CT
  wiring.

### UniFi Network and Protect

These are separate **read-only** integrations, even when both applications run
on one console. They poll fixed local HTTPS endpoints through `home-http
transport`. Neither uses cloud login or allows device writes or camera media
access. Firmware compatibility is unverified. First
[create application keys and verify the leaf certificate](hardware-matrix.md#unifi-setup-and-hardware-checks).

For a **UDM Pro that routes the board's LAN**, open **Discovery → Scan LAN**
on the local owner dashboard. On each approved interface (`HOME_INTERFACES`
or `--interface`), the board can suggest the private IPv4 default gateway
on port 443. It reads local routes, not other hosts. A suggestion is **not**
proof that the router is a UniFi console. Check the displayed interface and
address, select the gateway, then enter only the Network API key and the
independently verified certificate fingerprint. Pairing is read-only. The
board rechecks the route before sending the key over pinned HTTPS. If the
route changes, cancel and scan again. The gateway suggestion expires five
minutes **after the scan**, not five minutes after you open the form. Have
the key and trusted fingerprint ready before scanning. Setup also closes
after five idle minutes or five failed attempts. **Cancel** dismisses an
expired form. A timeout or HTTPS connection error is different: check that
the board can reach the console and that `home-http-transport` is running.
The form clears the key on submission; a failed request is never replayed.

To troubleshoot a timeout before TLS, check board → console management TCP/443.
If the board is in a DMZ, the rule belongs in the board's zone row under the
Gateway column, not the reverse; a return-only policy cannot start the
connection. When appropriate, allow only the board as source, with any source
port, to the verified local gateway address on TCP destination 443, ordered
above the relevant drop; do not open WAN access or relax isolation. See
[Zone-Based Firewalls in UniFi](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi).
An independent self-signed CA warning differs from a timeout: TLS reached the
peer, but that does not prove identity or require disabling verification.
After setup, confirm fresh quality in Rooms.

Use **Discovery → Manual setup** for Protect, a separate controller, port
8443, or if the gateway is not listed (for example, equal-cost routes to
different gateways on one interface). Enter `unifi_network` or
`unifi_protect` as the integration ID. For API clients, `POST /v1/setup`
with `{"integration":"unifi_network","candidate_id":"manual"}` or replace
`manual` with the selected candidate ID from `GET /v1/discovery`. Use the
returned typed form. The full manual form is:

| Field | What to enter |
|---|---|
| `host` | LAN host such as `unifi.local` or a private IP, without a scheme, port or path. Use the console/NVR, not an individual camera. |
| `port` | Optional text: `443` (blank/default) or `8443`. |
| `api_key` | The application's secret key, 1–512 printable ASCII characters without spaces. Not a password or a cloud token. |
| `certificate_sha256` | SHA-256 of the HTTPS leaf certificate's DER bytes. The form accepts 64 hex digits with optional colons or whitespace and normalizes to lowercase. |

Before sending any HTTP request or API key, the transport checks the exact
leaf pin, certificate dates and TLS proof of key possession. The pin replaces
CA and hostname checks; there is no automatic trust on first use. Verify it
independently, even when the console has a familiar name.

Setup reads the unique Network gateway `_id` from `stat/device` or Protect
recorder `nvr.id` from `bootstrap`. This vendor ID becomes the instance's
`external_id`. The driver checks it again on open and refresh and rejects a
different ID, even if the TLS pin matches. Setup stores the key under the
integration's own scope as `api_key-` followed by the first eight hex digits
of the instance ID. Keep that reference when rotating a setup-created key.

Alternatively, to seed or update known instances with `--config`, replace the
example vendor IDs, hosts, ports and pins below. The form's `host` is `endpoint`
in the file; `port` here is a number. The **only** `settings` field is
`certificate_sha256`, exactly 64 lowercase hex digits without separators or a
`sha256:` prefix. The pin is not the `external_id`.

```json
[
  {
    "integration": "unifi_network",
    "external_id": "synthetic-gw-0001",
    "endpoint": "unifi.local",
    "port": 443,
    "secret_scope": "unifi_network",
    "secret_key": "api_key",
    "settings": {
      "certificate_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  },
  {
    "integration": "unifi_protect",
    "external_id": "nvr-synthetic-0001",
    "endpoint": "unifi.local",
    "port": 443,
    "secret_scope": "unifi_protect",
    "secret_key": "api_key",
    "settings": {
      "certificate_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  }
]
```

For these file-configured examples, use the following entries in the **separate
0600 secret file** (or `HOME_SECRET_UNIFI_NETWORK_API_KEY` and
`HOME_SECRET_UNIFI_PROTECT_API_KEY`; see [Secrets](#secrets)). Use a distinct
`secret_key` for each instance in one scope. Never put key values in `settings`
or in the instance file.

```json
{
  "unifi_network:api_key": "REPLACE_WITH_NETWORK_KEY",
  "unifi_protect:api_key": "REPLACE_WITH_PROTECT_KEY"
}
```

After an API key rejection, replace the referenced secret locally and restart
`homed`. For certificate renewal, independently verify and update the pin in
the instance configuration before restarting. Keep the same vendor ID; adding
a second instance is not a rotation. See the [hardware checks](hardware-matrix.md#unifi-setup-and-hardware-checks)
for event gaps, private API compatibility and remote privacy. Neither driver
enables remote projection by default.

## Secrets

Resolution order at boot: persisted secret file first, then environment for any
remaining reference.

- Secret file (`--secrets`, default `<db>.secrets`): JSON object mapping
  `"scope:key"` to the credential value. Written atomically with mode 0600.
  A missing file is not an error; individual unavailable references are logged
  as warnings and never logged with their values.
- Environment: `HOME_SECRET_<SCOPE>_<KEY>` (uppercase; non-alphanumeric
  characters become `_`). For example scope `hue`, key `clip_v2` resolves to
  `HOME_SECRET_HUE_CLIP_V2`.
- Values are redacted from every log, trace and export. The drill and stage
  tests assert that credential values never appear in SQLite, logs or
  backups.

## Rules (`--rules`)

An absent file, a blank file or `[]` adds no rules and does not clear persisted
automations. For configured rules, use one rule object, an array of rule objects,
or a wrapper:

```json
{
  "rules": [ ... ],
  "scenes": [{"id": "evening", "steps": [{"cap": "lamp-1", "set": true}]}],
  "overrides": [{"id": "manual-1", "capability": "lamp-1", "owner": "owner-1", "expires_utc_ms": null}]
}
```

Capability references resolve by endpoint name (unique endpoints, or the power
capability of a light), `endpoint:kind`, or `external_device:endpoint:kind`.
Rules, scenes, timers and overrides persist in SQLite; on restart rules restore
from the database, timers restore with UTC deadlines and skip missed physical
actions by default. The canonical rule schema and fixtures live in
`protocol/v1/schemas/rules.schema.json` and `protocol/v1/rules/`.

## Simulator flags (development and tests only)

Production builds must omit simulation routes; these flags exist for the stage
exit tests and local development.

- `--simulator-state PATH`: JSON device state. The `hue` section models a CLIP
  v2 bridge (lights, motion/light-level/temperature/device-power/button
  sensors, optional `*_valid` flags for staleness tests). The same file may
  contain deterministic `somfy` (TaHoma developer mode gateway) and `daikin`
  (reversible unit, bounds, lockouts, outdoor groups, cloud endpoints)
  sections. Editing the file adds/changes resources; the event stream reports
  add/update events. Fault entries use
  `{"operation":"set_control","kind":"timeout_after_write","skip":0,"remaining":1}`.
- `--sim-clock PATH`: `{"mono_ms":N,"utc_ms":N}`, read each tick.
- `--sim-stimulus PATH`: `{"seq":N,"ops":[{"capability":"motion-1","kind":"motion","quality":"stale"}]}`,
  applied once per content change.
- `--discovery-announcements PATH`:
  `{"interface":"eth0","announcements":[{"transport":"mdns","service_type":"_hue._tcp.local.","instance_name":"Hue bridge","addresses":["192.0.2.10"],"port":443,"attributes":"bridgeid=001788fffe123456;modelid=BSB002","ttl_ms":120000}]}`.
  Duplicate entries exercise deduplication; changing the address exercises
  identity-checked locator updates.
- `--simulate-bluez PATH`:
  `{"version":1,"adapter":{"id":"hci0","present":true,"powered":true,"blocked":false},"restart_seq":0,"notify_seq":0,"revoke_permissions":false,"devices":[{"address":"AA:BB:CC:DD:EE:01","name":"Battery Sensor","service_uuids":["0000180f-0000-1000-8000-00805f9b34fb"],"manufacturer_data":[{"company_id":4660,"data":[66,84,1,78]}],"battery_level":87,"flags":["read","notify"]}]}`.
  Editing advertisement fields emits Device1 updates; `battery_level` changes
  notify or update reads; `restart_seq` restarts BlueZ; `notify_seq` emits
  battery notifications; adapter present/blocked/powered changes disable and
  recover BLE.

## Cold archive (`--archive-*`)

Local sealing is opt-in. Dataset projection and operations data are separate
opt-ins. See [backup-restore.md](backup-restore.md).

**Production Hub export is unavailable.** This build has no verified TLS
transport for archive uploads. Setting `--archive-hub-endpoint` or
`HOME_ARCHIVE_HUB_ENDPOINT` makes `homed` reject the configuration at startup
with `InvalidConfig`, even if a CA file is supplied. Leave the endpoint unset
to use the local spool. The loopback simulator is for testing only; do not
give it production tokens or use it to bypass TLS.

| Flag | Environment | Default |
|---|---|---|
| `--archive-spool-dir PATH` | `HOME_ARCHIVE_SPOOL_DIR` | `<db>.archive-spool` when enabled |
| `--archive-projection-dir PATH` | `HOME_ARCHIVE_PROJECTION_DIR` | `<db>.dataset-projection` when enabled |
| `--archive-bucket NAME` | `HOME_ARCHIVE_BUCKET` | none (remote export off) |
| `--archive-sim-endpoint HOST:PORT` | `HOME_ARCHIVE_SIM_ENDPOINT` | none (simulation only) |
| `--archive-hub-endpoint HOST` | `HOME_ARCHIVE_HUB_ENDPOINT` | unset (unsupported; rejected at startup) |
| `--archive-tls-ca PATH` | `HOME_ARCHIVE_TLS_CA` | none (a CA alone does not enable uploads) |
| `--archive-token-ref NAME` | `HOME_ARCHIVE_TOKEN_REF` | `HOME_ARCHIVE_TOKEN` |
| `--archive-device-credential-ref NAME` | `HOME_ARCHIVE_DEVICE_CREDENTIAL_REF` | none |
| `--archive-quota-capacity-bytes N` | `HOME_ARCHIVE_QUOTA_CAPACITY_BYTES` | 0 |
| `--archive-seal-ms N` / `--archive-upload-ms N` | `HOME_ARCHIVE_SEAL_MS` / `HOME_ARCHIVE_UPLOAD_MS` | 0 (disabled) |
| `--archive-dataset-repo OWNER/NAME` | `HOME_ARCHIVE_DATASET_REPO` | none |
| `--archive-ops-dataset` / `--archive-ops-repo` / `--archive-ops-sampled` / `--archive-ops-salt HEX32` | `HOME_ARCHIVE_OPS_*` | off |
| `--archive-allow-sensitive` | `HOME_ARCHIVE_ALLOW_SENSITIVE` | false (default excludes credentials, occupancy, presence schedules, network IDs, images, audio, AI transcripts) |

## Local inference (`--ai-*`)

Loopback-only, disabled by default. `--ai-endpoint URL` (loopback required),
`--ai-model ID` (default `qwen/qwen3.5-4b`), `--ai-sim-fake`,
`--ai-request-timeout-ms`, `--ai-max-queue`. The AI never gets a command socket,
credentials or shell, and cannot perform automatic physical writes in v1.

## home-http environment

The Rust service is configured entirely by environment (see
[space.md](space.md) and [systemd.md](systemd.md)):

- local mode: `HOME_HTTP_LOCAL_ADDR` (loopback only), `HOME_HTTP_TLS_CERT_FILE`,
  `HOME_HTTP_TLS_KEY_FILE`, `HOME_HTTP_STATIC_DIR`, `HOME_HTTP_LOCAL_SOCKET`,
  `HOME_HTTP_RP_ID`, `HOME_HTTP_RP_ORIGIN`, `HOME_HTTP_ALLOWED_HOSTS`,
  `HOME_HTTP_ALLOWED_ORIGINS`, `HOME_HTTP_AUTH_STATE_FILE`,
  `HOME_HTTP_REMOTE_RP_ID`, `HOME_HTTP_REMOTE_ORIGIN`,
  `HOME_HTTP_REMOTE_CREDENTIAL_FILE`, `HOME_HTTP_MACHINE_TOKEN`,
  `HOME_HTTP_ENROLLMENT_CODE`.
- transport mode: `HOME_HTTP_TRANSPORT_SOCKET` (default
  `/run/home-http-transport/transport.sock`), `HOME_HTTP_TRANSPORT_PEER_UID`
  (required `homed` UID; checked with `SO_PEERCRED`). One request/response per
  Unix connection with 4-byte big-endian length-prefixed JSON; bounds are 128
  KiB request, 32 headers, 4 MiB body, 24 MiB+1 KiB response frame, 8 active
  connections. Allowed ports are 80 (HTTP) and 443/8443 (HTTPS); redirects are
  not followed; cloud metadata destinations are rejected. Public credentials use
  WebPKI trust. LAN certificates normally use exact CN/SAN binding to
  `tls_external_id`. For UniFi, `tls_external_id` and `verified_peer_id` must
  both be `sha256:<pin>`, where `<pin>` is the lowercase leaf digest in
  `tls_certificate_sha256`, not the vendor ID. LAN TLS permits 1.2/1.3; Space/connector/WebPKI modes
  remain TLS 1.3-only. The same
  socket carries strict v2 DTLS operations for SmartThings: DTLS 1.2 only,
  ECDHE-ECDSA-AES128-GCM-SHA256, P-256, OCF root server verification, bounded
  persistent sessions (8), and self-signed client certificates minted locally
  by the transport. SmartThings may reach LAN UDP ports 49152–49160 and 5684;
  no other integration receives that policy. See
  [systemd.md](systemd.md) for the dedicated service and
  [hardware-matrix.md](hardware-matrix.md) for the vendor-leaf trust limitation.
- connect mode: `HOME_HTTP_SPACE_WSS_URL` (must be `wss://…/v1/connect` on port
  443), `HOME_HTTP_REMOTE_SOCKET`, `HOME_HTTP_INSTANCE_ID`,
  `HOME_HTTP_FORWARDED_USER` (sent as `x-forwarded-user` on the WSS upgrade;
  falls back to `HOME_HTTP_INSTANCE_ID` when unset/empty),
  `HOME_HTTP_HF_TOKEN`/`HOME_HTTP_HF_TOKEN_FILE`,
  `HOME_HTTP_DEVICE_CREDENTIAL`/`HOME_HTTP_DEVICE_CREDENTIAL_FILE`,
  `HOME_HTTP_SPACE_CA_FILE`.
- space mode: `HOME_HTTP_SPACE_ADDR`, `HOME_HTTP_SPACE_HOST`,
  `HOME_HTTP_SPACE_ORIGIN`, `HOME_HTTP_STATIC_DIR`,
  `HOME_HTTP_SPACE_BEHIND_INGRESS` (default `false`; `true`/`1`/`yes` skips
  local TLS and serves plain HTTP only behind the trusted HF TLS ingress, never
  expose the plain listener directly; unknown/empty values fail startup),
  `HOME_HTTP_DEVICE_CREDENTIAL`/`_FILE`, `HOME_HTTP_REMOTE_CONTROL_ENABLED`,
  `HOME_HTTP_REMOTE_TARGETS_FILE`, `HOME_HTTP_FORWARDED_IDENTITY_HEADER`,
  `HOME_HTTP_TLS_CERT_FILE`, `HOME_HTTP_TLS_KEY_FILE` (and inline
  `HOME_HTTP_TLS_CERT_PEM`/`HOME_HTTP_TLS_KEY_PEM`; required by the default TLS
  1.3 listener and skipped only when `HOME_HTTP_SPACE_BEHIND_INGRESS=true`),
  `HOME_HTTP_OIDC_ISSUER` (falls back to HF-injected `OPENID_PROVIDER_URL`),
  `HOME_HTTP_OIDC_CLIENT_ID` (falls back to HF-injected `OAUTH_CLIENT_ID`;
  explicit `HOME_HTTP_OIDC_*` values take precedence),
  `HOME_HTTP_OIDC_REDIRECT_URI`, `HOME_HTTP_OIDC_AUTHORIZATION_ENDPOINT`,
  `HOME_HTTP_OIDC_TOKEN_ENDPOINT`, `HOME_HTTP_OIDC_JWKS_URI`,
  `HOME_HTTP_OIDC_ALLOWED_IDENTITIES` (comma-separated `issuer|subject|principal`
  entries; map only the owner's verified `iss`/`sub` to `local-owner` to match
  the board's WebAuthn grants, never to the connector UID; see the
  [Space example](space.md#environment-space)),
  `HOME_HTTP_HF_SPACE_OWNER`, `HOME_HTTP_HF_SPACE_NAME`,
  `HOME_HTTP_HF_API_BASE`.

Private HF Docker Spaces use `sdk: docker`, `app_port: 7860` and
`hf_oauth: true` (HF injects `OAUTH_CLIENT_ID` and `OPENID_PROVIDER_URL`) and
require `HOME_HTTP_SPACE_HOST`, `HOME_HTTP_HF_SPACE_OWNER`,
`HOME_HTTP_HF_SPACE_NAME`, the device credential, the OIDC allowed identities
and the remaining OIDC endpoint/redirect settings. Set
`HOME_HTTP_SPACE_BEHIND_INGRESS=true` only behind the HF TLS ingress; the
board connector still requires TLS 1.3 to the HF edge. See
[space.md](space.md#hugging-face-space-settings).

No example file in `deploy/` contains a real credential; placeholders are
marked `REPLACE`.

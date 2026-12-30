# Private Space deployment

The Space is a **private** Hugging Face Docker Space running `home-http` in
`space` mode and serving the Hearth Svelte frontend at the root path (branded
Home). Hearth is the frontend codename from `Hearth-Svelte5-Plan.md`; it loads
the same-origin filtered replica read-only by default. The Space keeps a disposable,
filtered in-memory replica, authenticates browser users via HF OIDC, and
accepts the board's outbound authenticated WSS connection at `/v1/connect`. It
cannot read board credentials or open connections to the house. The board
initiates every connection; there is no home WAN listener, router forwarding,
VPN, mTLS or general reverse proxy.

> **Verified on a real private Docker Space (2026-12-22).** The image built and
> started on HF `cpu-basic` hardware; public HTTPS `GET /healthz` and the static
> UI returned 200; `/v1/auth/login` issued a PKCE S256 redirect to
> `https://huggingface.co/oauth/authorize`; and a WSS upgrade to `/v1/connect`
> returned `101 Switching Protocols` with the board HF bearer token, device
> credential and `x-forwarded-user`. HF does not inject `x-forwarded-user` on
> machine WSS upgrades: without it the Space returns 401, and with the
> connector-supplied identity header the upgrade succeeds. The Space still
> verifies the private Space through the HF API and requires a hashed device
> credential. Remote control remains disabled by default. Browser owner login
> and the board connector use separate credentials.

## Hugging Face Space settings

Configure the private Docker Space on Hugging Face with:

- `sdk: docker`, building `deploy/space/Dockerfile`.
- `app_port: 7860` (the container listens on `HOME_HTTP_SPACE_ADDR`, default
  `0.0.0.0:7860`).
- `hf_oauth: true`, which makes HF inject `OAUTH_CLIENT_ID` and
  `OPENID_PROVIDER_URL` and forward the authenticated user identity for
  browser sessions (not machine WSS upgrades; see
  [header forwarding](#header-forwarding-and-private-upgrade-verification)).
- Private visibility. The service verifies the private-Space API on every board
  upgrade.

Required Space variables/secrets: `HOME_HTTP_SPACE_HOST`,
`HOME_HTTP_HF_SPACE_OWNER`, `HOME_HTTP_HF_SPACE_NAME`,
`HOME_HTTP_DEVICE_CREDENTIAL` (or `HOME_HTTP_DEVICE_CREDENTIAL_FILE`),
`HOME_HTTP_OIDC_ALLOWED_IDENTITIES`, and the OIDC redirect/endpoint settings
`HOME_HTTP_OIDC_REDIRECT_URI` (for example
`https://<host>/v1/auth/callback`), `HOME_HTTP_OIDC_AUTHORIZATION_ENDPOINT`,
`HOME_HTTP_OIDC_TOKEN_ENDPOINT` and `HOME_HTTP_OIDC_JWKS_URI`.
`HOME_HTTP_OIDC_ISSUER` and `HOME_HTTP_OIDC_CLIENT_ID` may be omitted when HF
injects `OPENID_PROVIDER_URL` and `OAUTH_CLIENT_ID`; when both are present,
the explicit `HOME_HTTP_OIDC_*` values take precedence. The other OIDC
endpoint/redirect/identity settings remain required.

Set `HOME_HTTP_SPACE_BEHIND_INGRESS=true` when running behind HF's
TLS-terminating ingress. Use it **only** behind the trusted HF TLS ingress and
never expose the plain HTTP listener directly. Leave it unset/false (the
default) when the container must terminate TLS 1.3 itself with
`HOME_HTTP_TLS_CERT_PEM`/`HOME_HTTP_TLS_KEY_PEM` or
`HOME_HTTP_TLS_CERT_FILE`/`HOME_HTTP_TLS_KEY_FILE`; missing, partial or unknown
values fail startup.

## Build the image

For the existing private `mfuntowicz/home` Space, `make deploy space DRY_RUN=1`
previews the changed build inputs using your local Hugging Face login and `uv`.
`make deploy space` publishes those changes against the checked revision and
waits for that revision to run. It does not change settings or credentials.
When adding a new Hearth source file, include it in the production input
list in `deploy/space/deploy.py`. Unlisted frontend files stay local.
For coordinated history upgrades, update the Space first, then run
`make deploy board` from the same checkout.

`deploy/space/Dockerfile` is a multi-stage build that reuses the repository's
own build steps:

1. Hearth stage (`oven/bun:1.5.0`): `bun install --frozen-lockfile` + `vite
   build` from `hearth/` produces the static frontend served at `/`. In
   `remote_view`, Home shows the board's filtered devices, readings and recent
   activity, including devices without a floor-plan match. A failed connection
   never selects simulated data. Host `node_modules` and build output are excluded.
2. Rust stage (`rust:1.100.0-bookworm`): `cargo build --release --locked` from
   the workspace produces `home-http`.
3. Runtime stage (`debian:bookworm-slim`): non-root `home` user, binary at
   `/opt/home/bin/home-http`, Hearth static files at `/opt/home/ui/build`,
   listens on port 7860.

Build from the repository root:

```sh
docker build -f deploy/space/Dockerfile -t home-space .
```

The image starts `home-http space` directly. The listener has two modes:

- **Default TLS 1.3 listener (`HOME_HTTP_SPACE_BEHIND_INGRESS` unset/false).**
  In the private Space's settings, add **runtime secrets** named
  `HOME_HTTP_TLS_CERT_PEM` and `HOME_HTTP_TLS_KEY_PEM`. Paste the full PEM
  blocks, including the BEGIN/END lines and real line breaks (not literal
  `\n`, quoted strings or filenames). Use the leaf certificate followed by its
  intermediates and the matching unencrypted private key. Alternatively mount
  the certificate and key read-only and set both `HOME_HTTP_TLS_CERT_FILE` and
  `HOME_HTTP_TLS_KEY_FILE`. Use one complete pair only; missing, partial and
  mixed configurations fail startup. The entrypoint inherits both variables;
  no shell expansion, temporary files, Docker build arguments or keys in the
  image are needed. The listener requires TLS 1.3 (`rustls` with `aws-lc-rs`,
  no client certificate or 0-RTT).
- **Trusted HF ingress (`HOME_HTTP_SPACE_BEHIND_INGRESS=true`).** HF ingress
  terminates public TLS at the HF edge and forwards plain HTTP to the
  container on port 7860. In this mode the service logs an explicit warning,
  skips `space_tls_config`, and serves plain HTTP on the configured listener;
  TLS cert/key secrets are not required or read. Enable this only for the HF
  Space behind its TLS ingress and never expose the plain listener directly.
  Host/origin, private-Space, OIDC, device-credential and forwarded-identity
  checks remain enforced.

The default TLS listener requires an HTTPS backend on port 7860, including WSS
upgrades and streaming SSE. Public HTTPS termination alone is insufficient if
the ingress forwards plain HTTP to the container and the trusted-ingress opt-in
is not set. Do not follow authenticated redirects to work around ingress
mismatches. Never put credentials in the repository or public Space variables.
Restart the Space after changing TLS secrets or the ingress mode.

## Environment (Space)

Required:

| Variable | Purpose |
|---|---|
| `HOME_HTTP_SPACE_HOST` | Exact Space hostname (also the default origin `https://<host>`). |
| `HOME_HTTP_DEVICE_CREDENTIAL` or `HOME_HTTP_DEVICE_CREDENTIAL_FILE` | Distinct random device credential (≥16 printable bytes), provisioned locally and as a Space secret. |
| `HOME_HTTP_TLS_CERT_PEM`, `HOME_HTTP_TLS_KEY_PEM` | Multiline runtime secrets for the default TLS 1.3 listener. Alternatively mount the certificate and key read-only and set **both** `HOME_HTTP_TLS_CERT_FILE` and `HOME_HTTP_TLS_KEY_FILE` to paths readable by `home`. Use one complete pair only; missing, partial and mixed configurations fail startup. Not required or read when `HOME_HTTP_SPACE_BEHIND_INGRESS=true`. |
| `HOME_HTTP_OIDC_ISSUER`, `HOME_HTTP_OIDC_CLIENT_ID`, `HOME_HTTP_OIDC_REDIRECT_URI`, `HOME_HTTP_OIDC_AUTHORIZATION_ENDPOINT`, `HOME_HTTP_OIDC_TOKEN_ENDPOINT`, `HOME_HTTP_OIDC_JWKS_URI` | HF OIDC authorization code + PKCE S256 configuration with an exact redirect URI. `HOME_HTTP_OIDC_ISSUER` falls back to HF-injected `OPENID_PROVIDER_URL`, and `HOME_HTTP_OIDC_CLIENT_ID` falls back to `OAUTH_CLIENT_ID`; explicit `HOME_HTTP_OIDC_*` values take precedence. The other endpoint/redirect variables remain required. |
| `HOME_HTTP_OIDC_ALLOWED_IDENTITIES` | Comma-separated `issuer\|subject\|principal` entries. Use the verified OIDC `iss` and `sub`, never browser-supplied identity details. |
| `HOME_HTTP_HF_SPACE_OWNER`, `HOME_HTTP_HF_SPACE_NAME` | Owner/Space name for private-Space verification. |

For the owner's entry, the third field must match the board's WebAuthn grant
principal exactly: `local-owner`, **not** the connector's Unix UID or
`remote-uid-…`. For example, replace the issuer and subject placeholders with
the exact token claims before setting this Space secret:

```text
<issuer>|<owner-sub>|local-owner,<issuer>|<viewer-sub>|viewer
```

Omit the second entry if no viewer is authorized. Give viewers distinct
principals: anyone mapped to `local-owner` can use its live grants. The mapping
alone never enables control; a current board-issued grant covering the target
is still required.

Optional:

| Variable | Default | Purpose |
|---|---|---|
| `HOME_HTTP_SPACE_ADDR` | `0.0.0.0:7860` | Listen address inside the container. |
| `HOME_HTTP_SPACE_BEHIND_INGRESS` | `false` | Opt-in trusted-ingress mode: `true`/`1`/`yes` serves plain HTTP for the HF TLS edge (skip local TLS); `false`/`0`/`no` requires the default TLS 1.3 listener. Unknown or empty values fail startup. Never expose the plain listener directly. |
| `HOME_HTTP_SPACE_ORIGIN` | `https://<host>` | Public origin. |
| `HOME_HTTP_STATIC_DIR` | `ui/build` | Static site directory. |
| `HOME_HTTP_REMOTE_CONTROL_ENABLED` | `false` | Enable relayed commands (read-only first). |
| `HOME_HTTP_SHELLY_GRID_CHANNEL` | unset | Opt in to a two-clamp Shelly Pro EM display. Set `0` or `1` to the net grid channel (positive import, negative export). The other channel must be positive for solar generation. Leave unset if the wiring is unknown. |
| `HOME_HTTP_SPACE_METER_HISTORY` | `0` | With the grid channel configured, `1` enables the authenticated rolling 24-hour chart. The Space keeps only the three exported energy counters in memory. |
| `HOME_HTTP_SPACE_DNS_HISTORY` | `0` | Set to `1` to accept the board's opt-in DNS minute counts and serve them to signed-in viewers. No query log, domains or client addresses. |
| `HOME_HTTP_REMOTE_TARGETS_FILE` | none | JSON object of target policies (`allowed_values`, `min`, `max`). |
| `HOME_HTTP_FORWARDED_IDENTITY_HEADER` | `x-forwarded-user` | Platform-forwarded authenticated identity header. |
| `HOME_HTTP_HF_API_BASE` | `https://huggingface.co` | HF API base for private-Space verification. |

The meter view requires one unambiguous pair named `Shelly Pro EM channel 0`
and `Shelly Pro EM channel 1` from the same integration instance. Only an
authenticated snapshot carries the `X-Home-Shelly-Grid-Channel` setting. It
does not enable a driver, expand the export filter or grant control. With
fresh readings from the same poll, home load is solar generation plus signed
grid flow. In Energy, Consumption is solar plus import, before subtracting
export. All four power readings are in watts.
The rolling 24-hour chart uses differences of the meter's Wh registers.
Each bar stacks solar and import above zero, with export below zero. The
legend shows accumulated energy over the measured portion of the last day,
not the meter's lifetime or current watts. For example, 300 W for four
minutes adds 20 Wh (0.020 kWh). Small totals use Wh, larger totals kWh.
Intervals spanning long gaps or counter resets do not count as usage.

### Rolling board history

The Space keeps its working copy in RAM. To recover the last day after a
controller, connector, Space or whole-board restart, [enable the connector's
private state directory on the board](systemd.md#optional-dashboard-history). Set
`HOME_HTTP_SHELLY_GRID_CHANNEL` on the connector to the same channel as on
the Space. To include DNS, enable `--dashboard-counters` on `dnsd` and set
`HOME_HTTP_DNS_COUNTERS=/run/dnsd-metrics/counters.json` on the connector.
Each source is optional. Only enable history if all signed-in viewers may
see those activity patterns.

On the existing authenticated WSS upgrade, both ends must opt in to history
and to the particular series. Each controller boot still starts a fresh
stream. The connector waits for the full filtered snapshot before it can
publish the saved window under the **new** epoch and revision. Old browser
cursors, grants and commands do not carry over.

The board remembers a random ID for its current sharing policy. Changing
the exported channels or remote origin, or using the emergency stop, replaces
that ID. Restoring the previous settings does not recover the old window.
Changing the Space, connector identity, device credential, viewer allowlist
or Space history permissions also starts fresh. A temporary outage is not
a permission change.

Energy additionally requires the same meter instance, channel assignment,
device IDs and three register IDs. Replacing the meter does not erase DNS
history. Changing the DNS source drops its history; a resolver restart only
resets the counter baseline. Missing intervals stay blank. No browser or
Space request runs a board database query. Space-only meter history still
collects between browser visits but cannot restore a cold Space.

If an upgrade left a gap, the local owner can [preview and recover missing
Energy minutes](systemd.md#recover-missing-energy-minutes) from confirmed
meter samples on the board. Only the portion still inside the rolling window
can appear here. The board's Activity view can show older readings. The
`1 h` and `15 min` controls change bar width, not retention.

To request a series, use the signed-in snapshot's epoch header on
`GET /v1/history?capability=…&start_utc_ms=…&end_utc_ms=…&resolution=…`:

- `X-Home-Meter-History`: one of the exported import, generation or return
  capability IDs, resolution `raw`. Confirmed readings are synchronized at
  most once per minute. Allow up to two extra minutes at the left edge for
  clipping the first interval.
- `X-Home-DNS-History`: `dns.queries`, resolution `1m`, up to 24 hours.
  Rows are `[UTC minute start in ms, total queries, served, blocked]`.
  Served includes successful forwarded, cached, local and coalesced answers.
  Failed and access-denied queries count towards total queries but not
  served or filter-blocked. The blocked percentage uses the total as its
  denominator. A sampled zero is distinct from a missing minute.

Refresh the snapshot if the epoch changes. History is unavailable when
disconnected. These routes do not permit arbitrary events, local-only
capabilities, names, per-client details, or raw DNS requests.

## Header forwarding and private upgrade verification

Top-level `GET` document navigations to static UI paths accept
`cross-site`/`same-site` fetch metadata because browsers retain it across the
OIDC redirect back to `/` and when the direct Space URL is opened from Hugging
Face. All `/v1/*` API requests still require `same-origin`/`none` fetch
metadata, except the bound OIDC callback.

The Space verifies both conditions and fails closed:

1. **Forwarded identity.** Exactly one non-empty forwarded identity header must
   be present (default `x-forwarded-user`). Zero, multiple, empty, over 256
   bytes or non-printable/control-character values are rejected.
2. **Private Space.** Using the presented Space-access token, the service calls
   `GET <api_base>/api/spaces/<owner>/<space>` and requires HTTP 200 with
   `"private": true`. A public Space, an invalid token or an unavailable
   verifier is rejected.

HF injects the browser OIDC identity during browser sessions, but does **not**
inject `x-forwarded-user` on machine WSS upgrades to `/v1/connect`. As an
explicit platform compatibility behavior, the board's connector (`home-http
connect`) sends all three headers over TLS on the WSS upgrade:

- `Authorization: Bearer <HF token>`
- `x-home-device-credential: <device credential>`
- `x-forwarded-user: <HOME_HTTP_FORWARDED_USER>` (falls back to
  `HOME_HTTP_INSTANCE_ID` when unset/empty)

The Space still enforces exactly one non-empty forwarded identity header, a
valid private Space verified with the HF token, the distinct device credential
and the forwarded identity before upgrading. The connector-supplied identity
header is compatibility with HF's machine-upgrade behavior, not an
authentication substitute. Verify the private upgrade carries the forwarded
identity header before enabling remote control; the offline tests exercise
this with a deterministic fake verifier.

## Board connector (outbound only)

Follow [systemd.md](systemd.md) to provision the board connector. Set
`HOME_HTTP_SPACE_WSS_URL=wss://<space-host>/v1/connect`,
`HOME_HTTP_REMOTE_SOCKET=/run/homed/remote.sock` and
`HOME_HTTP_FORWARDED_USER=<identity>` in its environment file. The identity is
sent as `x-forwarded-user` over TLS because HF does not inject it on machine
WSS upgrades; when unset/empty it falls back to `HOME_HTTP_INSTANCE_ID`. The
unit sets `HOME_HTTP_HF_TOKEN_FILE` and `HOME_HTTP_DEVICE_CREDENTIAL_FILE` to
private systemd credential copies, not the root-only sources in `/etc/home`,
and unsets `HOME_HTTP_HF_TOKEN`/`HOME_HTTP_DEVICE_CREDENTIAL` so inline env
overrides cannot bypass `LoadCredential=`. Provision the source files from a
root hidden prompt (see [systemd.md](systemd.md#optional-remote-access)); never
export tokens or run a user-owned installer as root. After local approval, start
the dedicated outbound-only service:

```sh
sudo systemctl enable --now home-http-connect.service
```

Validation enforces: `wss` scheme only, no userinfo, no query/fragment (secrets
are never accepted in URLs), path exactly `/v1/connect`, port 443 in
production, a non-empty `HOME_HTTP_FORWARDED_USER` (at most 256 printable ASCII
bytes, `0x21..=0x7e`), device credential distinct from the HF token, and
production trust anchors (`webpki-roots`, optionally extended with
`HOME_HTTP_SPACE_CA_FILE`). WebSocket compression is disabled. Reconnect uses jittered 1–60 s backoff; the
connection is marked offline after 45 s without a valid frame; heartbeats every
15 s. On disconnect, control sessions are revoked and unsubmitted requests
discarded; the Space never queues offline device commands. Regardless of the
Space's listener mode, the board connector must still connect with TLS 1.3 to
the HF edge (`wss://` on port 443); `HOME_HTTP_SPACE_BEHIND_INGRESS` does not
relax the connector's TLS validation.

### Optional Janitor

Update the private Space first, then the board connector and resident
LFM3-Omni worker. Leave remote control off while checking chat. Both
[board opt-ins](systemd.md#optional-janitor) are required: the operator
enables `homed-janitor.socket` and sets `HOME_HTTP_JANITOR=1` on the
connector, **not** the Space. There is no model URL or API key.

The connector and Space negotiate `X-Home-Janitor: 1` on the existing
authenticated WSS upgrade. The same header on a signed-in `GET /v1/snapshot`
indicates a ready link, not a model health check. Ask a read-only question
to check the worker. If unavailable, check the board units and negotiation;
do not expose a port. A failed question is not queued or replayed.

**Privacy:** the private Space sees the question and streamed reply.
`POST /v1/janitor` sends the question and current view, not the transcript.
The Space selects a limited set of already shared facts, such as room and
device labels, readings, and opted-in aggregate DNS counts. The model gets
temporary target names, not device IDs. Answers return only on the asking
request, not the shared event stream. Do not enter secrets or capture
request and response bodies in logs.

`remote_view` can ask but cannot act. A proposed light or climate change
requires [scoped control](#deployment-sequence-read-only-first-then-scoped-grants),
an active board grant and a fresh confirmed reading. Prose never issues a
command. Review the target and old and new values before **Confirm**.
The one-use review expires within 30 seconds; another question replaces it.
`POST /v1/janitor/confirm` rechecks the session, link, grant, policy and
target revision before submitting through the normal command path. If the
result is uncertain, check `GET /v1/commands/{id}` with the same ID; **do
not retry the POST**. Only `confirmed` indicates device evidence.

### Optional Open-Meteo forecast

Set all three values below in the connector's **board-only** environment
file. Use the centre of your town rather than a precise address. For example:

```ini
HOME_HTTP_WEATHER_CITY="Lyon"
HOME_HTTP_WEATHER_LATITUDE=45.76
HOME_HTTP_WEATHER_LONGITUDE=4.84
```

Restart `home-http-connect.service` to apply the change. Remove all three
settings and restart it to opt out. Neither the Space nor the browser needs
an API key or location settings.

The board sends the coordinates to [Open-Meteo](https://open-meteo.com/)
at startup and once an hour, even with no dashboard open. It retries failed
requests after five minutes. The private dashboard receives the town name,
update time and five daily forecasts in Europe/Paris time, not the coordinates.
The last forecast is marked stale after 90 minutes and hidden after six hours.
An outage does not stop meter updates or local control.

The connector and Space negotiate `X-Home-Weather: 1` on the existing WSS
upgrade. Only on that link, binary messages carry the latest forecast;
the controller's v1 replication messages remain text. A signed-in dashboard
requests the same extension on `/v1/events` to receive the latest `weather`
event and subsequent updates. These events have no device event ID, do not
advance the device cursor and cannot keep a disconnected board online.

Forecast data: [Open-Meteo](https://open-meteo.com/) under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), rounded for display.

## Deployment sequence (read-only first, then scoped grants)

1. **Deploy read-only.** Start the Space with `HOME_HTTP_REMOTE_CONTROL_ENABLED`
   unset/false. The browser dashboard shows the filtered replica only; no
   command route is usable. Verify login, snapshot, SSE and connectivity status.
2. **Verify the board connection.** Start `home-http connect` on the board.
   Confirm the private WSS upgrade, authentication, the forwarded identity
   header and the private-Space check. Test board sleep/restart and snapshot
   recovery (stale-epoch resync falls back to a full snapshot).
3. **Prepare scoped control.** Follow [remote credential provisioning](auth-and-recovery.md#provisioning-the-remote-credential)
   on the board. Set `HOME_HTTP_REMOTE_CONTROL_ENABLED=true` and restart the
   Space before authorizing a grant; a disconnect invalidates existing grants.
   On the local UI approve specific target IDs and permitted values (lights and
   approved HVAC only), confirm the remote credential fingerprint and complete
   the board-issued challenge. Test unauthorized commands (denied, zero device
   writes), revoke a live grant and exercise the kill switch.
4. **Keep remote administration out.** Remote control permits only the approved
   writable kinds; safety overrides, locks, alarms, pairing, shell, firmware,
   raw packets, secret export and model installation are denied by the local
   policy validator.

## Replica and replay semantics

The board sends a consistent snapshot at revision R, buffers subsequent deltas
and delivers R+1 onward. The Space replaces state atomically from a full
snapshot on gaps or stale epochs, drops duplicates, and re-requests resync. A
new random epoch is assigned at boot and whenever export scope changes. Hidden
changes cannot create apparent gaps. The wide snapshot limit (256 KiB) is
separate from the 8 KiB command limit.

The browser opens `/v1/events` before requesting `/v1/snapshot`. The Space
returns the last included event ID in the snapshot's `X-Home-Event-ID` header.
Only later event IDs advance the view. A disconnect, scope change or gap marks
the view out of date until a complete snapshot is available. The activity list
is bounded and held in the browser, not a durable event log. SSE keep-alive
comments neither extend the browser session nor establish board liveness.

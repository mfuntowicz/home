# Private Space deployment

The Space is a **private** Hugging Face Docker Space running the same `home-http`
binary in `space` mode and the same static Svelte build as the local UI. It
keeps a disposable, filtered in-memory replica, authenticates browser users via
HF OIDC, and accepts the board's outbound authenticated WSS connection at
`/v1/connect`. It cannot read board credentials or open connections to the
house. The board initiates every connection; there is no home WAN listener,
router forwarding, VPN, mTLS or general reverse proxy.

> **Verified on a real private Docker Space (2026-12-22).** The image built and
> started on HF `cpu-basic` hardware; public HTTPS `GET /healthz` and the static
> UI returned 200; `/v1/auth/login` issued a PKCE S256 redirect to
> `https://huggingface.co/oauth/authorize`; and a WSS upgrade to `/v1/connect`
> returned `101 Switching Protocols` with the board HF bearer token, device
> credential and `x-forwarded-user`. HF does not inject `x-forwarded-user` on
> machine WSS upgrades: without it the Space returns 401, and with the
> connector-supplied identity header the upgrade succeeds. The Space still
> verifies the private Space through the HF API and requires a hashed device
> credential. Remote control remains disabled by default; browser owner login
> and the full board connector service still require deployment credentials.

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

`deploy/space/Dockerfile` is a multi-stage build that reuses the repository's
own build steps:

1. UI stage (`oven/bun:1.5.0`): `bun install --frozen-lockfile` + `bun run build`
   from `ui/` with the sibling `protocol/` fixtures produces the same static
   site the local service serves. Host `node_modules` are excluded.
2. Hearth stage (`oven/bun:1.5.0`): builds `hearth/` with `--base=/hearth/` so
   the read-only Ventuno projection is available under `/hearth/` alongside the
   classic dashboard at `/`. Hearth fetches the same-origin `/v1/session`,
   `/v1/snapshot` and `/v1/events` endpoints and reports commands as read-only
   while the Space `remote_view` feature set is active.
3. Rust stage (`rust:1.100.0-bookworm`): `cargo build --release --locked` from
   the workspace produces `home-http`.
4. Runtime stage (`debian:bookworm-slim`): non-root `home` user, binary at
   `/opt/home/bin/home-http`, static files at `/opt/home/ui/build` with Hearth
   at `/opt/home/ui/build/hearth`, listens on port 7860.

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
| `HOME_HTTP_REMOTE_TARGETS_FILE` | none | JSON object of target policies (`allowed_values`, `min`, `max`). |
| `HOME_HTTP_FORWARDED_IDENTITY_HEADER` | `x-forwarded-user` | Platform-forwarded authenticated identity header. |
| `HOME_HTTP_HF_API_BASE` | `https://huggingface.co` | HF API base for private-Space verification. |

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

# Private Space deployment

The Space is a **private** Hugging Face Docker Space running the same `home-http`
binary in `space` mode and the same static Svelte build as the local UI. It
keeps a disposable, filtered in-memory replica, authenticates browser users via
HF OIDC, and accepts the board's outbound authenticated WSS connection at
`/v1/connect`. It cannot read board credentials or open connections to the
house. The board initiates every connection; there is no home WAN listener,
router forwarding, VPN, mTLS or general reverse proxy.

> **Unverified in this environment.** No HF account, Space, OIDC provider or
> Internet access was available at test time. Offline tests use deterministic
> fakes; the image build, private-Space header forwarding and end-to-end TLS
> must be verified on the deployment platform (see
> [hardware-matrix.md](hardware-matrix.md)). Verify the private Space upgrade
> and header forwarding before enabling remote control.

## Build the image

`deploy/space/Dockerfile` is a multi-stage build that reuses the repository's
own build steps:

1. UI stage (`oven/bun:1.5.0`): `bun install --frozen-lockfile` + `bun run build`
   from `ui/` with the sibling `protocol/` fixtures produces the same static
   site the local service serves. Host `node_modules` are excluded.
2. Rust stage (`rust:1.100.0-bookworm`): `cargo build --release --locked` from
   the workspace produces `home-http`.
3. Runtime stage (`debian:bookworm-slim`): non-root `home` user, binary at
   `/opt/home/bin/home-http`, static files at `/opt/home/ui/build`, listens on
   port 7860.

Build from the repository root:

```sh
docker build -f deploy/space/Dockerfile -t home-space .
```

The image starts `home-http space` directly. In the private Space's settings,
add **runtime secrets** named `HOME_HTTP_TLS_CERT_PEM` and
`HOME_HTTP_TLS_KEY_PEM`. Paste the full PEM blocks, including the BEGIN/END
lines and real line breaks (not literal `\n`, quoted strings or filenames).
Use the leaf certificate followed by its intermediates and the matching
unencrypted private key. The entrypoint inherits both variables; no shell
expansion, temporary files, Docker build arguments or keys in the image are
needed. Never put credentials in the repository or public Space variables.
Restart the Space after replacing the pair.

The listener requires TLS 1.3 (`rustls` with `aws-lc-rs`, no client certificate
or 0-RTT). Verify that the deployment ingress supports an HTTPS backend on
port 7860, including WSS upgrades and streaming SSE. Public HTTPS termination
alone is insufficient if the ingress forwards plain HTTP to the container.
Do not disable TLS or follow authenticated redirects to work around this.

## Environment (Space)

Required:

| Variable | Purpose |
|---|---|
| `HOME_HTTP_SPACE_HOST` | Exact Space hostname (also the default origin `https://<host>`). |
| `HOME_HTTP_DEVICE_CREDENTIAL` or `HOME_HTTP_DEVICE_CREDENTIAL_FILE` | Distinct random device credential (≥16 printable bytes), provisioned locally and as a Space secret. |
| `HOME_HTTP_TLS_CERT_PEM`, `HOME_HTTP_TLS_KEY_PEM` | Multiline runtime secrets for the listener. Alternatively mount the certificate and key read-only and set **both** `HOME_HTTP_TLS_CERT_FILE` and `HOME_HTTP_TLS_KEY_FILE` to paths readable by `home`. Use one complete pair only; missing, partial and mixed configurations fail startup. |
| `HOME_HTTP_OIDC_ISSUER`, `HOME_HTTP_OIDC_CLIENT_ID`, `HOME_HTTP_OIDC_REDIRECT_URI`, `HOME_HTTP_OIDC_AUTHORIZATION_ENDPOINT`, `HOME_HTTP_OIDC_TOKEN_ENDPOINT`, `HOME_HTTP_OIDC_JWKS_URI` | HF OIDC authorization code + PKCE S256 configuration with an exact redirect URI. |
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
| `HOME_HTTP_SPACE_ORIGIN` | `https://<host>` | Public origin. |
| `HOME_HTTP_STATIC_DIR` | `ui/build` | Static site directory. |
| `HOME_HTTP_REMOTE_CONTROL_ENABLED` | `false` | Enable relayed commands (read-only first). |
| `HOME_HTTP_REMOTE_TARGETS_FILE` | none | JSON object of target policies (`allowed_values`, `min`, `max`). |
| `HOME_HTTP_FORWARDED_IDENTITY_HEADER` | `x-forwarded-user` | Platform-forwarded authenticated identity header. |
| `HOME_HTTP_HF_API_BASE` | `https://huggingface.co` | HF API base for private-Space verification. |

## Header forwarding and private upgrade verification

The Space verifies both conditions and fails closed:

1. **Forwarded identity.** The platform must forward exactly one authenticated
   identity header (default `x-forwarded-user`). Zero, multiple, empty, over
   256 bytes or control-character values are rejected.
2. **Private Space.** Using the presented Space-access token, the service calls
   `GET <api_base>/api/spaces/<owner>/<space>` and requires HTTP 200 with
   `"private": true`. A public Space, an invalid token or an unavailable
   verifier is rejected.

The board's connector (`home-http connect`) sends `Authorization: Bearer <HF
token>` and `x-home-device-credential: <device credential>` headers on the WSS
upgrade. The Space checks the device credential, the bearer token and the
forwarded identity before upgrading. Verify on the real account that the
private upgrade carries the forwarded identity header before enabling remote
control; the offline tests exercise this with a deterministic fake verifier.

## Board connector (outbound only)

Follow [systemd.md](systemd.md) to provision the board connector. Set
`HOME_HTTP_SPACE_WSS_URL=wss://<space-host>/v1/connect` and
`HOME_HTTP_REMOTE_SOCKET=/run/homed/remote.sock` in its environment file. The
unit sets `HOME_HTTP_HF_TOKEN_FILE` and `HOME_HTTP_DEVICE_CREDENTIAL_FILE` to
private systemd credential copies, not the root-only sources in `/etc/home`.
After local approval, start the dedicated outbound-only service:

```sh
sudo systemctl enable --now home-http-connect.service
```

Validation enforces: `wss` scheme only, no userinfo, no query/fragment (secrets
are never accepted in URLs), path exactly `/v1/connect`, port 443 in
production, device credential distinct from the HF token, and production trust
anchors (`webpki-roots`, optionally extended with `HOME_HTTP_SPACE_CA_FILE`).
WebSocket compression is disabled. Reconnect uses jittered 1–60 s backoff; the
connection is marked offline after 45 s without a valid frame; heartbeats every
15 s. On disconnect, control sessions are revoked and unsubmitted requests
discarded; the Space never queues offline device commands.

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

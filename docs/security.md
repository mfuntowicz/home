# Security model and residual risk

Assume malicious LAN advertisements, stolen HF tokens, a compromised Space,
untrusted model output, process crashes and storage exhaustion. Trust the board
OS, the locally enrolled owner and compiled drivers. A compromised board or a
malicious compiled integration exceeds this design's isolation boundary.

## Boundaries

- The board owns identity, state, policy, timers, credentials and physical
  execution. The Space holds a disposable, filtered replica. No public home
  listener, router forwarding, VPN, mTLS or general reverse proxy.
- Only the board initiates remote WSS (outbound, port 443). A Space login alone
  cannot authorize physical writes; every relayed command needs a live
  board-issued scoped grant.
- With Internet, the Space and AI unavailable, the local UI, LAN drivers and
  deterministic rules continue.
- Device discovery creates suggestions. Only a local owner can pair hardware,
  approve network scope or grant remote control.
- All physical commands pass through local policy, including AI proposals.
  Persist intent before dispatch; check actor, grant, device, value, revision,
  deadline and idempotency.

## Authentication and grants

Covered in detail by [auth-and-recovery.md](auth-and-recovery.md):

- Local UI binds loopback for bootstrap; single-use short-lived owner
  enrollment code through the local console; local passkey enrollment; local
  login and recovery work offline; credential reset requires local physical or
  console access; no default password.
- Separate remote WebAuthn credential for the exact remote origin/RP ID,
  provisioned through a separate trusted local channel (no HTTP provisioning
  route); fingerprint confirmation and local grant; board-issued single-use
  challenges (60 s) and scoped 15-minute in-memory grants; freshness token
  (max 10 s) and durable command IDs for replay protection.
- Remote control starts disabled; initially lights and approved HVAC functions
  only; remote kill switch revokes grants and stops the connector without
  interrupting rules.

## Hardening checklist (implemented)

- Rust HTTP/WSS/OIDC TLS via `rustls` + `aws-lc-rs`, validated server certificate
  and hostname, TLS 1.3 for the Space transport, no client certificate, no 0-RTT,
  no authenticated redirects. SmartThings LAN DTLS uses the AWS-LC `aws-lc-sys`
  DTLS 1.2 API directly (no OpenSSL), exact cipher/P-256 policy and OCF root
  server verification. Vendor-specific LAN TLS compatibility stays separate.
- Separate UI origins; invalid Host/Origin rejected; CSRF tokens for state
  changes; cross-origin API access denied; restrictive CSP; framing disallowed;
  sensitive response caching disabled; assets served locally. Browser and machine
  routes are separate; the WSS machine endpoint is authenticated independently of
  cookies.
- Rate limits per identity and target, stricter for authentication and HVAC; one
  pending operation per target; payload size, nesting, connection and timeout
  budgets before allocation; WebSocket compression disabled.
- Dedicated OS users, minimum groups, explicit writable directories,
  `NoNewPrivileges`, empty capability sets, `ProtectSystem=strict`, `PrivateTmp`,
  no core dumps (see [systemd.md](systemd.md)). Inference worker is the only
  component that may access accelerator nodes; the board discovery client gets
  only required BlueZ system-bus operations; no raw Bluetooth privileges and no
  D-Bus exposure to the dashboard.
- The HTTP units use systemd `LoadCredential=` for the local TLS certificate/key
  and the connector's HF token and device credential. Mutable device credentials
  and dashboard passkey state use separate service-owned files (0600) in private
  state directories (0700); SQLite holds device secret references only. No TPM
  is assumed. Redact headers, tokens, full payloads and private prompts from logs.
- Audit principal, target, action, policy decision, time, command ID and outcome;
  bounded retention; denied requests logged without credentials. Production builds
  omit simulation routes.

**Provisioning gap:** not every secret uses systemd credentials. Preconfigured
device credentials are imported into the same mutable store as paired devices.
Optional local machine-token and enrollment-code overrides are environment
variables, not `LoadCredential=` inputs. Keep any environment file root-only;
prefer automatic one-time enrollment on the physical console. The connector's
HF token and device credential are root-only `LoadCredential=` sources, and its
unit unsets the inline env overrides; provision them interactively into 0600
files rather than shell exports or user-owned root scripts. Verify credential
delivery, rotation and service isolation on the board before deployment.

## §12 delivery checklist verification

Confirmed against the repository on the development host:

- **No Internet-facing listener.** `homed` binds only pathname Unix sockets under
  `/run/homed`. `home-http local` binds a loopback address only (enforced:
  `parse_listen_addr` rejects non-loopback). `home-http connect` binds no
  listener (outbound only). The Space binds its container listener on the private
  Space host, not the house network.
- **No remote setup endpoint.** Discovery, pairing, setup, instance administration
  and remote-control policy routes are mounted only by the local router and
  require an authenticated local owner session; the Space router exposes only
  session/snapshot/events/commands and the machine `/v1/connect` endpoint.
- **No committed credentials.** `deploy/`, `docs/` and examples contain only
  `REPLACE` placeholders and environment references; tests use throwaway fixture
  values and assert they never reach SQLite, logs or backups.
- **No sensitive log lines.** Secret values, raw BLE addresses, household
  activity, prompts and tokens are redacted; the restore drill and stage tests
  assert credential values are absent from databases, logs and backups.

## Residual risk

A compromised Space serves the JavaScript, can falsify the display and may use a
live grant within its scope. WebAuthn authenticates a session and does not
guarantee that the screen showed the intended action. Limit grants accordingly.
For actions needing stronger assurance, require a separate trusted confirmation
surface showing the exact target and operation, or keep those actions local. Do
not claim end-to-end command integrity against a compromised UI.

The LAN device transport (`home-http transport`) has two distinct TLS trust
models. Both check certificate dates and TLS proof of private-key possession:

- For devices such as Hue, the leaf's CN and any SANs must match the requested
  `tls_external_id` exactly. This does not pin the certificate or require an
  independent vendor CA chain. An attacker with another certificate and key
  claiming the same identity could impersonate the device.
- **UniFi Network and Protect** require the owner-pinned SHA-256 digest of the
  exact DER leaf instead of checking its CN/SAN or CA chain. No HTTP bytes,
  including `X-API-KEY`, are sent until the pinned handshake succeeds. There is
  no unpinned fallback. Verify the [fingerprint independently](hardware-matrix.md#unifi-setup-and-hardware-checks)
  at setup and on every renewal. Pinning an attacker's certificate or losing
  control of the pinned private key can expose the API key. The gateway `_id`
  or recorder `nvr.id` is checked in the response **after** sending the key;
  that application identity cannot protect against a bad pin.

Public/cloud requests use WebPKI validation, redirects are not followed,
metadata destinations are rejected, and Space/connector modes remain TLS 1.3
only. SmartThings DTLS additionally requires a locally verified OCF server chain
and passes only the enrolled `di` identity into the driver.

UniFi Network hardware checks verified owner-led enrollment and one confirmed
gateway status reading on a single UDM Pro. Broader Network compatibility and
UniFi Protect hardware remain unverified.

Additional known gaps: real HF Bucket/Xet deployment, real private Space
OIDC/header forwarding, physical Hue button pairing/actuation, physical BLE
battery GATT, Somfy/Daikin hardware, full SmartThings driver hardware writes,
NPU/GenieX inference, and systemd unit installation/hardening on the board.
AArch64 builds/tests, io_uring selection,
measurement/restore runs, real Hue discovery/TLS identity transport and real
BlueZ discovery were verified on the board. See
[hardware-matrix.md](hardware-matrix.md).

# Authentication, enrollment and recovery

All routes below are implemented by `home-http local` (Rust) and are mounted
only in local mode. The remote Space build hides them at the server router.
There is no default password. Browser routes use a server-side session cookie
(`home_session`, `Secure; HttpOnly; SameSite=Strict`) plus a CSRF token
(`x-csrf-token`) for state changes; the machine route
`GET /v1/machine/ping` requires a bearer token independently of cookies.

## Local owner passkeys (WebAuthn)

The local UI binds loopback for bootstrap. The owner enroll/recovery ceremony
uses a vetted WebAuthn implementation (`webauthn-rs`) with `rp_id`/`rp_origin`
from `HOME_HTTP_RP_ID` / `HOME_HTTP_RP_ORIGIN` (defaults `localhost` /
`https://localhost:<port>`). The owner principal is the fixed `local-owner`.

| Route | Purpose |
|---|---|
| `GET /v1/auth/session` | Enrollment/session status (`authenticated`, `enrolled`, `principal`, `csrf_token` when authenticated). |
| `POST /v1/auth/enroll/start` | First-time enrollment with the single-use console code. Body `{"code": "..."}`. Returns a registration ceremony (`ceremony_id` + challenge). |
| `POST /v1/auth/enroll/finish` | Complete enrollment. Body `{"ceremony_id": "...", "credential": <RegistrationPublicKeyCredential>}`. Persists the passkey and returns a session. |
| `POST /v1/auth/login/start` | Begin passkey login (empty body). Returns `login_id` + challenge. |
| `POST /v1/auth/login/finish` | Complete login. Body `{"login_id": "...", "credential": <PublicKeyCredential>}`. |
| `POST /v1/auth/recovery/start` | Offline recovery: fresh single-use console code, replacement passkey. Revokes all sessions on completion. |
| `POST /v1/auth/recovery/finish` | Complete recovery with the new credential. |
| `POST /v1/auth/logout` | Revoke the current session (requires CSRF). |
| `POST /v1/auth/revoke-sessions` | Revoke every session (requires CSRF). |

Enrollment and recovery codes are 32 lowercase hex characters, single-use, and
expire after 5 minutes (`DEFAULT_ENROLLMENT_TTL_MS`). Ceremonies expire after
60 s; at most 8 pending ceremonies. Auth routes are rate limited.

### Issuing an enrollment or recovery code (local console)

Two equivalent local-console paths:

1. **Automatic at startup.** When `HOME_HTTP_ENROLLMENT_CODE` is unset,
   `home-http local` generates a single-use short-lived code and prints it to
   stderr at startup (the supplied systemd unit directs it to `/dev/console`):
   `home-http owner enrollment code (single-use, short-lived): <code>`.
   Treat this as a physical-console secret: it is valid for 5 minutes and is
   consumed by the first enrollment or recovery.
2. **Operator-supplied.** Set `HOME_HTTP_ENROLLMENT_CODE` (for example via a
   root-owned 0600 `EnvironmentFile`) to install a known code. This override
   does not use `LoadCredential=`. Remove it after use so a later restart cannot
   issue the same code again.

Reset requires local physical or console access: there is no remote reset
endpoint, and a lost passkey can only be replaced with a fresh console code
(recovery revokes all existing sessions).

### State persistence

- Owner passkey: `HOME_HTTP_AUTH_STATE_FILE` (JSON `{"v":1,"passkey":...}`),
  written atomically with mode 0600. Without this file the passkey lives only
  in memory and is lost on restart.
- Sessions are in-memory only; restart invalidates them.

## Remote control (separate credential, local approval)

Remote control starts disabled. A local owner enables a specific set of target
IDs and permitted values; an HF login alone grants no device write permission.

### Configuration

- `HOME_HTTP_REMOTE_RP_ID` + `HOME_HTTP_REMOTE_ORIGIN` (must be configured
  together; exact Space host, e.g. the private Space hostname). The origin must
  be `https` with no path/query/fragment, and the RP ID must be an effective
  domain of the origin.
- `HOME_HTTP_REMOTE_CREDENTIAL_FILE`: the separately provisioned remote
  WebAuthn credential (JSON `{"v":1,"principal":"local-owner","passkey":...}`,
  mode 0600, written atomically). The remote credential is never the local
  owner passkey and is bound to the single local owner principal.

### Provisioning the remote credential

Initial provisioning is a **local, trusted-channel operation**: place the
credential file at `HOME_HTTP_REMOTE_CREDENTIAL_FILE` through a separate
trusted local channel (for example a one-time local console copy). There is
intentionally **no HTTP route that provisions the remote credential**, and
enrollment initiated solely by the Space is rejected. The service loads and
validates the file at startup (version `1`, principal `local-owner`).

### Local remote administration routes (owner session + CSRF)

| Route | Purpose |
|---|---|
| `GET /v1/remote` | Status: `enabled`, `kill_switch`, approved `targets`, in-memory `grants`, `connector_connected`. |
| `PUT /v1/remote/policy` | Enable/disable and set approved targets. Body `{"enabled":bool,"targets":[{"target":"<id>","allowed_values":[...]}]}`. Only writable kinds (power, brightness, color_temperature, rgb, climate_mode, target_temperature) are accepted; forbidden tokens (admin, safety_override, lock, alarm, pairing, shell, firmware, raw_packet, secret_export, model_install, credential, …) are denied; climate modes are limited to `heat`/`off`; numeric bounds intersect the descriptor. |
| `POST /v1/remote/enroll/start` | Begin a remote authorization challenge. Body `{"credential_id":"...","origin":"...","rp_id":"..."}`; origin/RP ID must match configuration and the credential must be enrolled; remote control must be enabled with targets. Returns a board-issued challenge (`challenge_id`, `challenge_b64`, scope, expiry). |
| `POST /v1/remote/enroll/finish` | Verify the remote assertion. Body `{"challenge_id":"<64 hex>","credential_id":"...","response":<PublicKeyCredential>}`. The board verifies challenge, exact origin, RP ID, signature and user verification, then creates a scoped grant. Returns the grant. |
| `POST /v1/remote/revoke` | Revoke a grant. Body `{"grant_id":"<64 hex>"}`. |
| `POST /v1/remote/kill-switch` | Engage/disengage the kill switch. Body `{"engage":bool}`. Engaging revokes all grants, stops the connector and does not interrupt rules. |

The remote credential fingerprint is SHA-256 of the credential ID (64 lowercase
hex); confirm the fingerprint on the local UI before granting. Challenges are
single-use random values bound in board memory to connection, principal,
credential, policy version, scope and expiry (60 s). Grants are in-memory,
scoped, short-lived (15 minutes, monotonic timer) and invalidated on local
revocation, restart, disconnect, policy change or expiry. The board issues a
short-lived freshness token rotated per connection (max 10 s validity) and
durable command IDs for replay protection.

### Revocation and kill switch

- `POST /v1/remote/revoke` removes one grant immediately.
- `POST /v1/remote/kill-switch` with `{"engage":true}` revokes all grants,
  stops the connector and blocks new authorizations until disengaged locally.
- Restarting homed clears in-memory grants and keeps remote control disabled.
- Removing `HOME_HTTP_REMOTE_CREDENTIAL_FILE` and restarting removes the remote
  credential; the next restart reports remote control not configured.

## Space OIDC sessions

See [space.md](space.md). The Space authenticates browser users through HF OIDC
(authorization code + PKCE S256 + state + nonce) with server-side sessions and
`Secure; HttpOnly; SameSite=Lax` cookies. A Space login alone cannot authorize
physical writes: every relayed command still requires a live board-issued grant.

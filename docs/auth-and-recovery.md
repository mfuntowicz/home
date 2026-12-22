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
  domain of the origin. Configure the same values for `homed` as
  `HOME_REMOTE_RP_ID` and `HOME_REMOTE_ORIGIN`.
- `HOME_HTTP_REMOTE_CREDENTIAL_FILE`: path on the board to the **separate**
  remote WebAuthn credential, e.g. `/var/lib/home-http-local/remote-credential.json`.
  This is writable local service state, not the local owner's `auth.json`,
  a Space secret or a connector credential.

### Provisioning the remote credential

There is **no registration CLI or HTTP provisioning route** in this project.
The `/v1/remote/enroll` flow below authorizes an existing credential. If you have
no trusted external registration process, leave remote control disabled.

1. Use a trusted external WebAuthn registration ceremony for the exact HTTPS
   Space origin and RP ID above. Require user verification, verify registration
   and bind the resulting public credential to the single local owner. Use a
   new passkey, not the local dashboard passkey. Its private key stays in the
   authenticator.
2. Export a UTF-8 JSON object with exactly three fields: integer `v` = `1`,
   string `principal` = `"local-owner"` and object `passkey` = the complete
   JSON serialization of the registered `webauthn_rs::prelude::Passkey`
   (compatible with the version in `Cargo.lock`). This is the verifier's
   record, **not** a browser registration response, assertion, PEM, credential
   ID, or JSON string containing an object. There is no embedded checksum or
   fingerprint field.
3. Transfer the file privately to the board. Obtain its SHA-256 checksum,
   credential ID and fingerprint independently from the trusted registration
   record. The ID is **unpadded base64url** of `passkey.cred_id()`; the
   fingerprint is the 64 lowercase hex digits of SHA-256 of that exact ID
   **text** in UTF-8, with no newline. Do not hash the decoded bytes. Set
   `credential_id` to the recorded ID in the shell, compare both results
   locally, and stop on any mismatch. File integrity is an
   installer check, not one performed by `home-http`.

   ```sh
   sudo sha256sum /secure-source/remote-credential.json
   printf '%s' "$credential_id" | sha256sum
   ```

4. With the [local service state directory](systemd.md#optional-remote-access)
   already created (mode `0700`), set `HOME_HTTP_REMOTE_CREDENTIAL_FILE` to
   the destination and install atomically while the dashboard is stopped:

   ```sh
   sudo systemctl stop home-http-local.service
   sudo install -m 0600 -o home-http-local -g home-http-local /secure-source/remote-credential.json \
     /var/lib/home-http-local/remote-credential.new
   sudo mv /var/lib/home-http-local/remote-credential.new /var/lib/home-http-local/remote-credential.json
   sudo systemctl start home-http-local.service
   ```

   With the remote RP and origin configured, startup loads this file. A missing
   file leaves the credential unavailable; invalid JSON, a malformed passkey,
   the wrong version or a different principal fails startup. Successful
   verification can update the stored passkey, so the initial file checksum
   is not a permanent fingerprint.

For approval, review the targets and permitted values under **Connectivity** on
the local dashboard. Sign in at the private Space in a separate top-level tab.
Start authorization locally with the recorded ID, origin and RP ID; match the
displayed fingerprint to your trusted record. Copy only the approval request
to **Connectivity → Space passkey**, use the remote passkey there, and copy
the signed response back to the local UI for verification. Never transfer
the credential file, console code, local passkey or session tokens.

### Local remote administration routes (owner session + CSRF)

| Route | Purpose |
|---|---|
| `GET /v1/remote` | Status: `enabled`, `kill_switch`, approved `targets`, in-memory `grants`, `connector_connected`. |
| `PUT /v1/remote/policy` | Enable/disable and set approved targets. Body `{"enabled":bool,"targets":[{"target":"<id>","allowed_values":[...]}]}`. Only writable kinds (power, brightness, color_temperature, rgb, climate_mode, target_temperature) are accepted; forbidden tokens (admin, safety_override, lock, alarm, pairing, shell, firmware, raw_packet, secret_export, model_install, credential, …) are denied; climate modes are limited to `heat`/`off`; numeric bounds intersect the descriptor. |
| `POST /v1/remote/enroll/start` | Begin authorization. Body `{"credential_id":"...","origin":"...","rp_id":"..."}` must match the configured credential and origin/RP pair. Remote control must be enabled with targets. Returns `challenge_id` (32 lowercase hex), `challenge_b64` (32 bytes, standard padded base64, 44 characters), `origin`, `rp_id`, `expires_utc_ms`. |
| `POST /v1/remote/enroll/finish` | Verify the assertion. Body `{"challenge_id":"<32 lowercase hex>","credential_id":"...","response":<PublicKeyCredential>}`. The local service verifies the challenge, origin, RP ID, signature and user verification. The board checks the binding and issues a scoped grant (`grant_id`, `expires_mono_ms`). |
| `POST /v1/remote/revoke` | Revoke a grant. Body `{"grant_id":"<32 lowercase hex>"}`. |
| `POST /v1/remote/kill-switch` | Engage/disengage the kill switch. Body `{"engage":bool}`. Engaging revokes all grants, stops the connector and does not interrupt rules. |

Challenges are single-use random values bound in board memory to connection, principal,
credential, policy version, scope and expiry (60 s). Grants are in-memory,
scoped, short-lived (15 minutes, monotonic timer) and invalidated on local
revocation, restart, disconnect, policy change or expiry. The board issues a
short-lived 32-lowercase-hex freshness token rotated per connection (max 10 s
validity). Durable command IDs protect against replay.

### Revocation and kill switch

- `POST /v1/remote/revoke` removes one grant immediately.
- `POST /v1/remote/kill-switch` with `{"engage":true}` revokes all grants,
  stops the connector and blocks policy edits and new authorizations. Only an
  explicit local `{"engage":false}` releases the switch. Saving a disabled
  policy does not release it; release does not re-enable control or restore grants.
- Restarting homed clears in-memory grants and keeps remote control disabled.
- Removing `HOME_HTTP_REMOTE_CREDENTIAL_FILE` and restarting removes the remote
  credential; the next restart reports remote control not configured.

## Space OIDC sessions

See [space.md](space.md). The Space authenticates browser users through HF OIDC
(authorization code + PKCE S256 + state + nonce) with server-side sessions and
`Secure; HttpOnly; SameSite=Lax` cookies. A Space login alone cannot authorize
physical writes: every relayed command still requires a live board-issued grant.

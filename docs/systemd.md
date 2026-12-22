# Systemd deployment (VENTUNO Q)

This guide matches `deploy/systemd/` and `deploy/config/`. The board runs four
services under separate OS identities:

| Service | User | Group | Role |
|---|---|---|---|
| `homed` | `homed` | `home-ipc` (+`homed`, `home-http-transport`) | Device identity, state, policy, SQLite, archives, IPC. |
| `home-http-local` | `home-http-local` | `home-http-local` (+`home-ipc`) | Local HTTPS dashboard, WebAuthn, owner API. |
| `home-http-connect` | `home-http-connect` | `home-http-connect` (+`home-ipc`) | Outbound WSS connector to one private Space. |
| `home-http-transport` | `home-http-transport` | `home-http-transport` | Bounded outbound HTTP/TLS transport for LAN/device drivers over a Unix socket. |

Use systemd with `LoadCredential=` and the `%d` credential-directory specifier
(systemd 247 or newer). The optional archive/inference workers get dedicated
identities and only their required data; neither has a command socket.

## 1. Create identities and directories

`deploy/systemd/home-users.conf` is a `systemd-sysusers` fragment:

```sh
sudo install -d /etc/sysusers.d
sudo install -m 0644 deploy/systemd/home-users.conf /etc/sysusers.d/home.conf
sudo systemd-sysusers
```

It creates the system users/groups and the `home-ipc` group shared by the IPC
sockets. Then create the state, config and credential directories:

```sh
sudo install -d -o homed -g homed -m 0700 /var/lib/home
sudo install -d -o home-http-local -g home-http-local -m 0700 /var/lib/home-http-local
sudo install -d -o root -g home-ipc -m 0710 /etc/home
sudo install -d -o root -g root -m 0700 /etc/home/tls /etc/home/credentials
```

The service users can traverse `/etc/home` but cannot list or modify it.
Only the system manager needs to read the TLS and connector credential sources.
The connector needs no writable state. `StateDirectory=home-http-local` also
creates or corrects the dashboard's private state directory at service start.
The transport service uses `RuntimeDirectory=home-http-transport` (mode 0750,
owned by `home-http-transport:home-http-transport`); `homed` is added to that
private group by `home-users.conf` solely to traverse the directory and connect
to the socket. Existing installations must re-run `systemd-sysusers` (or add
the group membership and restart services).

## 2. Install binaries and the UI

```sh
ZIG=~/.zig/latest/zig
"$ZIG" build -Doptimize=ReleaseSafe
sudo install -d /opt/home/bin /opt/home/ui
sudo install -m 0755 zig-out/bin/homed /opt/home/bin/homed
cargo build --release --locked -p home-http
sudo install -m 0755 target/release/home-http /opt/home/bin/home-http
cd ui && bun install --frozen-lockfile && bun run build && cd ..
sudo cp -a ui/build /opt/home/ui/build
```

## 3. Configuration and secrets

Use these examples for a **fresh** installation. Replace the sample bridge and
rules with locally verified configuration before starting. To start empty, set
`homed.json` to `[]` and leave `rules.json` absent, blank, or set to `[]`.
The unit may keep `--rules /etc/home/rules.json` in all three cases. This adds
no rules from the file; it does not erase rules already stored in SQLite.
Never overwrite existing pairing or authentication state when upgrading.

```sh
sudo install -m 0640 -o root -g homed deploy/config/homed.json.example /etc/home/homed.json
sudo install -m 0640 -o root -g homed deploy/config/rules.json.example /etc/home/rules.json
sudo install -m 0600 deploy/config/homed.env.example /etc/home/homed.env
sudo install -m 0600 deploy/config/home-http-local.env.example /etc/home/home-http-local.env
sudo install -m 0600 deploy/config/home-http-connect.env.example /etc/home/home-http-connect.env
sudo install -m 0600 deploy/config/home-http-transport.env.example /etc/home/home-http-transport.env
id -u homed
id -u home-http-local
id -u home-http-connect
sudoedit /etc/home/homed.env /etc/home/home-http-transport.env /etc/home/homed.json /etc/home/rules.json
```

- `homed.env` supplies the numeric peer UIDs used by `homed.service`
  (`HOME_LOCAL_PEER_UID`, `HOME_REMOTE_PEER_UID`). Set them to the real UIDs of
  `home-http-local` and `home-http-connect` (`id -u home-http-local`). These are
  the only additional identities allowed on `local.sock`/`remote.sock`; peer UID
  is checked with `SO_PEERCRED`.
- systemd reads the root-only environment files. The HTTP units set credential
  paths using `%d` in `Environment=`; **remove old `_FILE` overrides for TLS,
  the HF token and the device credential** from existing environment files.
  `EnvironmentFile=` overrides unit environment values and does not expand `%d`.

### Device credentials

`homed` uses one mutable `--secrets` file for both initial and paired device
credentials. Leave it absent for first-time pairing. For preconfigured devices,
prepare a private JSON file using `deploy/config/homed.secrets.example` as the
format, outside the checkout. With `homed` stopped, import it **once**:

```sh
sudo test ! -e /var/lib/home/homed.secrets &&
  sudo install -o homed -g homed -m 0600 /secure-source/homed.secrets /var/lib/home/homed.secrets
```

For an upgrade, use the previous `/etc/home/homed.secrets` as the source if it
holds the current credentials. Preserve an encrypted backup; retire the obsolete
copy after migration. Never reseed on restart. The writable directory allows
`homed` to create and replace its store under `ProtectSystem=strict` without
granting it write access to `/etc`. SQLite holds only scoped references.

### Local HTTPS and authentication

The example listens on loopback at `https://localhost:8787`. On the board,
generate a private key and certificate signing request for that hostname
(OpenSSL 3; do not overwrite an existing key during an upgrade):

```sh
sudo openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
  -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  -keyout /etc/home/tls/local-key.pem -out /etc/home/tls/local.csr
sudo chmod 0600 /etc/home/tls/local-key.pem
```

Give **only the CSR** to a trusted local CA. Request a server-authentication
certificate with the `localhost` DNS SAN and install its PEM chain (leaf first,
then intermediates). Install the issuing CA's public trust anchor in the owner's
browser before enrollment. Never disable certificate verification.

```sh
sudo install -o root -g root -m 0600 local-chain.pem /etc/home/tls/local-cert.pem
```

The local unit loads the certificate and unencrypted PEM key as read-only
credentials for `home-http-local`. Restart it after renewal. Keep the hostname,
`HOME_HTTP_RP_ID` and `HOME_HTTP_RP_ORIGIN` consistent. The automatic enrollment
code is sent to the board console. Open the trusted local address in the
owner's browser, enter the code and select **Create owner passkey** within
five minutes. The passkey is saved to `/var/lib/home-http-local/auth.json`.
See [auth-and-recovery.md](auth-and-recovery.md) for recovery and revocation.

### Optional remote access

Set the exact private Space WSS URL in `/etc/home/home-http-connect.env`.
Prepare a Space-only HF token and a **different** random device credential in
private files. Install them only when enabling the connector:

```sh
sudo install -o root -g root -m 0600 /secure-source/hf-space-token /etc/home/credentials/hf-space-token
sudo install -o root -g root -m 0600 /secure-source/device-credential /etc/home/credentials/device-credential
```

The connector unit loads these two files at start. Restart after rotation. If
using an additional public CA file, install `/etc/home/space-ca.pem` as
`root:home-http-connect` mode 0640. Verify the [read-only Space](space.md) first.

**Provision connector secrets without environment variables.** The unit enforces
`LoadCredential=` and unsets `HOME_HTTP_HF_TOKEN` and
`HOME_HTTP_DEVICE_CREDENTIAL`, so values placed in `/etc/home/home-http-connect.env`
or exported in a shell are ignored. Do not run an installer script from a
user-writable home directory as root. Provision the root-only source files from
a hidden prompt in a root shell, for example:

```sh
sudo /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/bash -ec '
umask 077
install -d -o root -g root -m 0700 /etc/home/credentials
cd /etc/home/credentials
IFS= read -rsp "HF Space token: " token </dev/tty
echo >/dev/tty
[[ ${#token} -ge 8 && ${#token} -le 8192 && $token != *[![:graph:]]* ]] || exit 1
tmp=$(mktemp .hf.XXXXXXXX)
trap "rm -f -- $tmp" EXIT
printf %s "$token" >"$tmp"
unset token
mv -fT -- "$tmp" hf-space-token
'
```

Provision the distinct device credential the same way (using the value stored in
the Space secret), then `systemctl restart home-http-connect.service`. Rotate
both credentials by atomic replacement and restart; never paste them into shell
history, URLs, service env files or diagnostics.

For control, configure matching remote RP and origin pairs in `homed.env` and
`home-http-local.env`. Install the separate, locally approved WebAuthn credential
from the trusted enrollment channel while the local dashboard is stopped:

```sh
sudo install -o home-http-local -g home-http-local -m 0600 /secure-source/remote-credential.json \
  /var/lib/home-http-local/remote-credential.json
```

Set `HOME_HTTP_REMOTE_CREDENTIAL_FILE` to that path. The local service must be
able to update this file after verification. Never give it to the connector.

## 4. Install and start units

```sh
sudo install -m 0644 deploy/systemd/home-http-transport.service /etc/systemd/system/home-http-transport.service
sudo install -m 0644 deploy/systemd/homed.service /etc/systemd/system/homed.service
sudo install -m 0644 deploy/systemd/home-http-local.service /etc/systemd/system/home-http-local.service
sudo install -m 0644 deploy/systemd/home-http-connect.service /etc/systemd/system/home-http-connect.service
sudo systemctl daemon-reload
sudo systemctl enable --now home-http-transport.service
sudo systemctl enable --now homed.service
sudo systemctl enable --now home-http-local.service
sudo systemctl enable --now home-http-connect.service   # only after local approval
```

Check that the unprivileged services started and the listener presents the
trusted certificate. On the board, with the local CA installed in the system
trust store:

```sh
sudo systemctl is-active homed.service home-http-local.service
sudo -u homed test -w /var/lib/home
sudo -u home-http-local test -w /var/lib/home-http-local
curl --fail --resolve localhost:8787:127.0.0.1 https://localhost:8787/healthz
```

After pairing and owner enrollment, check that each service can read its own
mode-0600 state, restart the services, then verify offline login and the paired
inventory without re-enrolling. Do not print secret files or enrollment codes.

## 5. Socket permissions and groups

`homed` creates `/run/homed` via `RuntimeDirectory=homed` (mode 0750, owner
`homed:home-ipc`) and the sockets with mode 0660. The `home-ipc` group grants
directory traversal and socket access; the per-socket peer UID allowlists then
bind each identity to a fixed handler set:

- `local.sock`: only `homed` + `HOME_LOCAL_PEER_UID` (`home-http-local`).
- `remote.sock`: only `homed` + `HOME_REMOTE_PEER_UID` (`home-http-connect`).

A wrong-UID peer is closed before dispatch. The remote socket derives its origin
from the socket and ignores supplied roles, local flags and device IPs.

`home-http-transport` creates `/run/home-http-transport/transport.sock` (mode
0660, directory 0750) and accepts only the configured
`HOME_HTTP_TRANSPORT_PEER_UID` (the `homed` UID) over the Unix socket. `homed`
connects to it via `HOME_TRANSPORT_SOCKET`; no inbound network listener or
generic outbound proxy is exposed. Device TLS identity is bound per request to
the vendor certificate CN/SAN; metadata destinations and redirects are rejected.
For a vendor LAN leaf sent without its issuer, TLS verifies validity, exact
identity and key possession but not an independent vendor CA chain — see
[hardware-matrix.md](hardware-matrix.md).

## 6. Hardening applied by the units

The units use:

- `NoNewPrivileges=yes`, empty `CapabilityBoundingSet`/`AmbientCapabilities`.
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
  `ProtectKernelTunables/Modules/ControlGroups/Logs=yes`, `RestrictSUIDSGID=yes`,
  `LockPersonality=yes`, `RestrictNamespaces=yes`.
- `LimitCORE=0` (no core dumps). `homed` allows writes to `/var/lib/home` and
  `/run/homed` via `ReadWritePaths`; `StateDirectory` makes only the dashboard's
  own persistent state writable to it under `ProtectSystem=strict`.
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`; `homed` also allows
  `AF_NETLINK` (no raw Bluetooth or packet sockets; BLE uses the system bus).
- `homed`: `PrivateDevices=yes` (disable unnecessary devices); grant a device
  node explicitly only if a driver genuinely needs one. `UMask=0027`.

Board-specific guidance (verify on the actual board):

- **BlueZ system bus:** allow the `homed` user only the required `org.bluez`
  operations via a D-Bus system policy drop-in; do not expose D-Bus to the
  dashboard and do not grant raw Bluetooth privileges. Real BlueZ discovery and
  GetManagedObjects were verified on the board in a user process; the systemd
  D-Bus policy drop-in itself was not installed/verified on the board.
- **Egress/LAN restrictions:** enforce with OS firewall controls (nftables on the
  board): `home-http-connect` may initiate only WSS to the configured Space host
  on port 443; `homed` may reach only owner-approved LAN interfaces/ports for the
  configured drivers. Verify against DNS changes and required Hub/Xet endpoints.
- **io_uring:** the shared Zig I/O backend probes ring creation and falls back to
  standard I/O when unavailable; record kernel, backend, fallback reason and
  operation counts on the target. Do not relax system security or enable polling
  CPUs to force ring availability.

## 7. Restore and backup

See [backup-restore.md](backup-restore.md) and [restore-drill.md](restore-drill.md).
Back up `/var/lib/home/homed.db` (SQLite online backup) and the archive spool;
keep `/var/lib/home/homed.secrets`, the dashboard credential state and offline
recovery keys separate.

# Systemd deployment (VENTUNO Q)

This guide matches `deploy/systemd/` and `deploy/config/`. The board runs
these services under separate OS identities:

| Service | User | Group | Role |
|---|---|---|---|
| `homed` | `homed` | `home-ipc` (+`homed`, `home-http-transport`, `homed-assistant`) | Device identity, state, policy, SQLite, archives, IPC. |
| `homed-assistant` | `homed-assistant` | `homed-assistant` (+`fastrpc`) | Resident LFM3-Omni text chat on the Hexagon NPU when provisioned. |
| `dnsd` | `dnsd` | `dnsd` | Local caching/filtering DNS forwarder with independent lifetime. |
| `home-http-local` | `home-http-local` | `home-http-local` (+`home-ipc`) | Local HTTPS dashboard, WebAuthn, owner API. |
| `home-http-connect` | `home-http-connect` | `home-http-connect` (+`home-ipc`) | Outbound WSS connector to one private Space. |
| `home-http-transport` | `home-http-transport` | `home-http-transport` | Bounded outbound HTTP/TLS transport for LAN/device drivers over a Unix socket. |

Use systemd with `LoadCredential=` and the `%d` credential-directory specifier
(systemd 247 or newer). The optional archive/inference workers get dedicated
identities and only their required data; neither has a command socket.

## Update a manually installed board

From the project checkout, use your existing trusted SSH alias `ventuno`
(`DEPLOY_HOST=other-alias` to override). The commands build the current working
tree for AArch64, verify the upload, then ask for sudo **in the board terminal**.
Use APT instead for package-managed binaries. Use Python 3.11 or newer,
OpenSSH and the [cross-build tools](#building-and-publishing-packages).

| Command | Update |
|---|---|
| `make deploy board` | Controller, installed assistant worker and `home-http` together, leaving DNS, UI files, models and settings alone |
| `make deploy homed` | Controller and local CLI, plus the matching `omni-infer` if already installed |
| `make deploy home-http` | Shared binary for active local, transport and connector services |
| `make deploy dnsd` | Resolver only, after validating the existing configuration as `dnsd` |
| `make deploy space` | [Private Docker Space](space.md#build-the-image), not the board |

Use `DRY_RUN=1` to preview. For a separate activation window, add
`STAGE_ONLY=1` to a board command, then run its printed `STAGED=…` command
from the same checkout. Staging does not restart services. Combine `STAGED=…`
with `DRY_RUN=1` to verify the upload and active systemd paths without sudo.
Only changed binaries are replaced. If only the worker differs, just
`homed-assistant` restarts. For an active assistant the installer checks that
the read-only CLI can connect and exit without sending a question. Boards
without a worker stay unprovisioned. Models and the DSP image are not replaced;
follow the [Hexagon instructions](hexagon.md#build-and-run) for DSP changes.
An active HTTP role can use a separate `home-http-*` copy under `/opt/home/bin`
if it matches the previous binary exactly. Unused copies and systemd overrides
are left alone. The installer rejects changed binaries, keeps previous executables
under `/opt/home` and takes a private online SQLite backup before a controller
schema upgrade.
If service startup or readiness fails it restores the prior binaries without
rewinding the database. Review retained backups after a successful rollout.
Restarting the controller or connector interrupts remote sessions and revokes
live control grants.

## Ubuntu arm64 packages

Use the signed packages below **or** install the binaries and units manually.
`homed` provides `homed`, `home-http`, `omni-infer`, the controller and
assistant units, the optional Janitor socket and three HTTP units.
`dnsd` provides the DNS daemon, its CPU-selection helper and unit.
Both install binaries under `/opt/home/bin`, vendor units under
`/usr/lib/systemd/system` and separate `sysusers.d` fragments. Neither ships
configuration, credentials, state, agent models, an HVX image or the UI bundle.

### Trust one suite

After the owner has [published the suite](#building-and-publishing-packages),
obtain the **full primary signing fingerprint independently** from the owner.
Set `APT_SIGNING_FINGERPRINT` to that uppercase value without spaces. Do not
take it from the download being verified. On the board, install `ca-certificates`,
`curl` and `gnupg` from Ubuntu. In Bash, select **one** suite: `release` for
tagged versions or `beta` for builds from `main`. Both use component `main`.

```bash
(
  set -euo pipefail
  : "${APT_SIGNING_FINGERPRINT:?Set the independently verified fingerprint}"
  test "$(dpkg --print-architecture)" = arm64
  suite=release  # or beta
  repo=https://huggingface.co/spaces/mfuntowicz/ppa-ubuntu-homed/resolve/main
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  curl -fsSL --proto '=https' --proto-redir '=https' \
    "$repo/home-archive-keyring.gpg" -o "$tmp/key.gpg"
  # Compare every primary fingerprint, not just the first key in the file.
  actual=$(gpg --homedir "$tmp" --batch --with-colons --show-keys "$tmp/key.gpg" |
    awk -F: '$1 == "pub" {primary=1} primary && $1 == "fpr" {print $10; primary=0}')
  if [[ "$actual" != "$APT_SIGNING_FINGERPRINT" ]]; then
    echo 'Unexpected archive signing key; stopped before installation' >&2
    exit 1
  fi
  key=/etc/apt/keyrings/home-archive-keyring.gpg
  sudo install -D -m 0644 "$tmp/key.gpg" "$key"
  printf 'deb [arch=arm64 signed-by=%s] %s %s main\n' "$key" "$repo" "$suite" |
    sudo tee /etc/apt/sources.list.d/home.list >/dev/null
  sudo apt-get -o APT::Update::Error-Mode=any update
  apt-cache policy homed:arm64 dnsd:arm64
)
```

Check the candidates and origin before installing. Never use `trusted=yes` or
grant global trust to the key. Switching to `release` does not automatically
downgrade a newer beta.

### Install and upgrade

**Previously installed by hand?** Back up configuration, credentials and state
first. Record which units are enabled and active. Files under
`/etc/systemd/system` override the vendor units: compare them with the packaged
units, keep local changes as drop-ins, and move obsolete full unit files aside
during a maintenance window. Preserve masks. Retire the manual
`/etc/sysusers.d/home.conf` only once both packages cover those identities.

```sh
sudo apt-get install homed:arm64 dnsd:arm64
sudo systemd-sysusers /usr/lib/sysusers.d/homed.conf /usr/lib/sysusers.d/dnsd.conf
sudo systemctl daemon-reload
```

First installation does not enable or start services. For a migration, use
`systemctl reenable` on previously enabled units to refresh old links and
`systemctl try-restart` on previously running units to pick up the new binaries.
For a fresh board, use the matching source checkout and continue below with
the directory commands in section 1, UI installation in section 2, configuration
in section 3 and service activation in section 4. Skip the manual installation
of users, binaries and unit files. For DNS alone, install only `dnsd`, apply
only `dnsd.conf` and follow the DNS directory, configuration and activation steps.

**Before upgrading `dnsd` from DoH**, edit `public_upstream` in
`/etc/dnsd/dnsd.json`. For FDN, keep `80.67.169.12` and `ns0.fdn.fr`, set
`"transport": "tls"` and `"port": 853`, remove `path`, and allow outbound
TCP 853. Validate with `sudo -u dnsd /opt/home/bin/dnsd validate-config
--config /etc/dnsd/dnsd.json`. Check a live lookup through the DoT resolver
before switching clients. Packages do not overwrite local configuration.

For subsequent upgrades:

```sh
sudo apt-get update
sudo apt-get install --only-upgrade homed:arm64 dnsd:arm64
```

On a running systemd host each upgraded package reloads the unit definitions
and requests restarts only for its active services. Before restarting an active
`dnsd`, the new binary validates the configuration as `dnsd`. If validation
fails, the running resolver is left in place and package configuration fails.
Fix validation or restart errors before retrying `sudo dpkg --configure -a`.
Normal systemd dependencies still apply, including `homed` wanting `dnsd`.
Never reinstall example configuration or reseed credentials on upgrade.

## 1. Create identities and directories

For **manual installation only**, `deploy/systemd/home-users.conf` is a
`systemd-sysusers` fragment:

```sh
sudo install -d /etc/sysusers.d
sudo install -m 0644 deploy/systemd/home-users.conf /etc/sysusers.d/home.conf
sudo systemd-sysusers
```

This creates the same identities as the packages. For **either** installation,
create the state, config and credential directories:

```sh
sudo install -d -o homed -g homed -m 0700 /var/lib/home
sudo install -d -o home-http-local -g home-http-local -m 0700 /var/lib/home-http-local
sudo install -d -o root -g home-ipc -m 0710 /etc/home
sudo install -d -o root -g root -m 0700 /etc/home/tls /etc/home/credentials
sudo install -d -o root -g dnsd -m 0750 /etc/dnsd
```

The service users can traverse `/etc/home` but cannot list or modify it.
`dnsd` is not a member of `home-ipc`; it reads only `/etc/dnsd` (mode 0750,
owned by `root:dnsd`) and never gets IPC socket traversal. Only the system
manager needs to read the TLS and connector credential sources.
The connector needs no writable state unless [dashboard history](#optional-dashboard-history)
is enabled. `StateDirectory=home-http-local` also
creates or corrects the dashboard's private state directory at service start.
The transport service uses `RuntimeDirectory=home-http-transport` (mode 0750,
owned by `home-http-transport:home-http-transport`); `homed` is added to that
private group by `home-users.conf` solely to traverse the directory and connect
to the socket. Existing installations must re-run `systemd-sysusers` (or add
the group membership and restart services).

## 2. Install binaries and the UI

Manual installation only:

```sh
ZIG=~/.zig/latest/zig
"$ZIG" build -Doptimize=ReleaseSafe
sudo install -d /opt/home/bin
sudo install -m 0755 zig-out/bin/homed /opt/home/bin/homed
sudo install -m 0755 zig-out/bin/omni-infer /opt/home/bin/omni-infer
sudo install -m 0755 zig-out/bin/dnsd /opt/home/bin/dnsd
sudo install -m 0755 deploy/systemd/detect-little-cores.sh /opt/home/bin/detect-little-cores.sh
cargo build --release --locked -p home-http
sudo install -m 0755 target/release/home-http /opt/home/bin/home-http
```

For either installation, build and install the dashboard separately on a fresh
system:

```sh
sudo install -d /opt/home/ui
cd ui && bun install --frozen-lockfile && bun run build && cd ..
sudo cp -a ui/build /opt/home/ui/build
```

## 3. Configuration and secrets

### Resident LFM3-Omni assistant

Starting `homed` pulls in `homed-assistant.service` without waiting for the
model. Stopping or restarting the controller also stops or restarts its
assistant. A worker crash or watchdog timeout restarts **only** the worker
after five seconds. Missing assets skip it; an unavailable NPU never selects
CPU or prevents home control. Do not enable this static unit separately.

Provision the pinned text model and the [matching V75 DSP image](hexagon.md#build-and-run)
once on the board. The `homed` package includes the worker and unit, not
the image or weights. Build the image and worker from the same revision with
`zig build install-omni -Dtarget=aarch64-linux-gnu -Dcpu=cortex_a55 -Doptimize=ReleaseSafe -Dhexagon=true`.
For a manual install, use that build's `omni-infer` in section 2. Transfer
the image to the board and use its local path below. The board needs
`libcdsprpc.so.1` and read access for the `fastrpc` group to
`/dev/fastrpc-cdsp-secure` and `/dev/dma_heap/system`. On the VENTUNO Q,
`qcom-fastrpc1` opens the `-secure` device even for an unsigned cDSP process.
Allowing only `/dev/fastrpc-cdsp` causes `open_device_node` to fail with
`Operation not permitted` before the worker can report readiness.

```sh
src="$HOME/.local/share/home/ai-models/lfm3-omni"
model=/opt/home/models/lfm3-omni
sudo install -d -m 0755 /opt/home/lib "$model/backbone" "$model/base"
sudo install -m 0644 zig-out/lib/libhome_omni_skel.so /opt/home/lib/
sudo install -g homed-assistant -m 0640 "$src/backbone/LFM3-Omni-2B-Q4_0.gguf" "$model/backbone/"
sudo install -g homed-assistant -m 0640 "$src/base/tokenizer.json" "$model/base/"
```

Stop the assistant before replacing mapped files. After section 4, if
`homed` is already active, `sudo systemctl start homed-assistant.service`
starts the worker without restarting the controller. Check readiness and attach:

```sh
systemctl show homed-assistant.service -p ActiveState -p StatusText -p NRestarts
sudo -u homed /opt/home/bin/homed agent --connect
# Owner terminal for reviewing device and automation changes:
sudo -u homed /opt/home/bin/homed agent --connect --privileged
```

`active` requires verified model files, a successful startup generation with
actual Hexagon INT8 work, and a listening private Unix socket. The
[home-aware CLI](configuration.md#local-lfm3-chat) must run as the controller's
non-root account. It checks peer credentials and socket ownership; do not make
the sockets public or add the worker to `home-ipc`. Keep the CLI and its parent
directories root-owned. Do not grant untrusted users access to the `homed`
account, arbitrary `homed` arguments or its files.

Upgrade the connected `homed` CLI and `omni-infer` together. Restart
`homed-assistant.service` to load a new worker. The CLI checks that the
worker supports native tool calls before sending a question. If the CLI is
installed separately from the controller, replace only that copy and the
worker; the controller does not need to restart.

`omni-infer --connect` is the raw model terminal, **without** home tools.
It clears the conversation on disconnect or after two idle minutes. Neither
terminal is a network endpoint or a Space feature. To keep the
controller running without inference, `sudo systemctl mask --now homed-assistant.service`
works for the packaged unit. For a manual unit in `/etc`, stop it and move
its unit file outside the systemd search path, then reload the manager.

### Controller configuration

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
- In `home-http-transport.env`, set `HOME_HTTP_TRANSPORT_PEER_UID` to the
  numeric result of `id -u homed`.
- systemd reads the root-only environment files. The HTTP units set credential
  paths using `%d` in `Environment=`; **remove old `_FILE` overrides for TLS,
  the HF token and the device credential** from existing environment files.
  `EnvironmentFile=` overrides unit environment values and does not expand `%d`.

### DNS forwarder (`dnsd`)

`dnsd` is a separate systemd service, not a child process of `homed`.
`homed.service` declares `Wants=dnsd.service` and `After=dnsd.service`, with no
`Requires`, `BindsTo` or `PartOf` relationship. Starting or restarting `homed`
therefore starts `dnsd` when it is not already running, while `dnsd` keeps its
independent lifetime: if `homed` stops or crashes, `dnsd` continues serving.
Conversely, homed continues to start when dnsd fails; the soft dependency does
not tie their failure domains together. `dnsd.service` uses `Type=notify`: the
daemon sends `READY=1` only after `validate-config` succeeds and all selected
listeners are bound. A bind or validation failure prevents the ready signal and
`Restart=on-failure` retries it.

`/etc/dnsd/dnsd.json` is the single source for DNS listeners, views, routes and
the encrypted public upstream. Homed does not duplicate listener or view policy,
and the unit reads no separate environment file for it. Install the safe
loopback example first:

```sh
sudo install -m 0640 -o root -g dnsd deploy/config/dnsd.json.example /etc/dnsd/dnsd.json
sudo /opt/home/bin/dnsd validate-config --config /etc/dnsd/dnsd.json
```

The loopback example explicitly binds listener id `1` to `127.0.0.1:1053` and
scopes view `home` to the `127.0.0.0/8` loopback prefix. For LAN clients, start
from `deploy/config/dnsd-lan.json.example`, which explicitly binds listener id
`1` on documentation address `192.0.2.10:53` and scopes view `home-lan` to
`192.0.2.0/24`. Replace both values with the board's real LAN address and
trusted client CIDR before installing; `dnsd` rejects unspecified listeners and
never creates a listener implicitly:

```sh
ip -br addr show wlp3s0
sudo install -m 0640 -o root -g dnsd <edited-lan-config> /etc/dnsd/dnsd.json
sudo /opt/home/bin/dnsd validate-config --config /etc/dnsd/dnsd.json
sudo systemctl restart dnsd.service
```

The LAN template selects FDN DoT (`ns0.fdn.fr`, `80.67.169.12:853`) with
certificate verification; do not configure a cleartext fallback. `dnsd.service`
runs as `dnsd:dnsd`, is allowed `CAP_NET_BIND_SERVICE` only so listener port
`53` can bind after the UID drop, and allows only `AF_UNIX AF_INET AF_INET6`
(`AF_UNIX` carries readiness and the [optional DNS query log](#optional-dns-query-log)).
The unit also enables systemd
sandboxing: `MemoryDenyWriteExecute`, `ProtectProc=invisible` / `ProcSubset=pid`,
`ProtectClock`, `ProtectHostname`, `RestrictRealtime`, and a syscall allow-list
of `@system-service` plus explicit `io_uring_setup`, `io_uring_enter` and
`io_uring_register` with `@privileged` and `@resources` denied (`EPERM` on
blocked calls). Explicit io_uring names are used because Ventuno's systemd 255
does not recognize `@io-uring`. By default the daemon has no writable state path.
An optional compiled blocklist may be installed as
`/etc/dnsd/blocklist.bin` (mode 0640, `root:dnsd`) and referenced by
`blocklist_path`; the daemon only reads it at startup and never fetches feeds.

Apply OS firewall rules before enabling a LAN listener. Permit `udp` and `tcp`
port `53` only from the trusted LAN CIDR to the board's listener address; never
expose recursion to WAN or untrusted VLANs. Permit outbound traffic only to the
configured router endpoints and public upstream (FDN DoT TCP port `853`).
Keep the router's DHCP/RA ownership unchanged; `dnsd` does not modify DHCP,
Router Advertisements, or router configuration. If a second listener is added
(for example IPv6), keep both in the same `/etc/dnsd/dnsd.json` and override
`ExecStart` with a drop-in that selects both ids:
`/opt/home/bin/dnsd serve --config /etc/dnsd/dnsd.json --listen 1 --listen 2`.
If the deployment binds only loopback port 1053, the capability can be removed
with a drop-in, but the default unit keeps the minimal port-53 capability.

On heterogeneous Ventuno hardware the unit pins `dnsd` to the efficiency
cluster before starting it. The root-only (`ExecStartPre=+`) helper
`/opt/home/bin/detect-little-cores.sh dnsd.service` reads
`/sys/devices/system/cpu/cpu*/cpu_capacity`, selects all CPUs at the minimum
capacity (the four Cortex-A55 cores, IDs `4-7`, on Ventuno), and applies
`systemctl set-property --runtime dnsd.service AllowedCPUs=...`. The helper
fails closed if capacity data or the systemd property update is unavailable;
it must remain a root-owned `0755` file. This requires cgroup v2 with the
`cpuset` controller and systemd 243 or newer (Ventuno runs systemd 255).

For a **manual installation only**, build and deploy the matching
efficiency-core binary with the Makefile:

```sh
# From the repository checkout; cross-builds aarch64 ReleaseSafe for Cortex-A55
make dnsd-cortex-a55 ZIG=~/.zig/latest/zig
sudo install -m 0755 zig-out/bin/dnsd-cortex-a55 /opt/home/bin/dnsd
# Or build a generic binary instead: make dnsd [OPTIMIZE=ReleaseFast] [TARGET=... CPU=...]
```

The `dnsd-cortex-a55` target runs `zig build dnsd -Doptimize=ReleaseSafe
-Dtarget=aarch64-linux-gnu -Dcpu=cortex_a55` and writes
`zig-out/bin/dnsd-cortex-a55`; the pinned unit will only schedule it on A55
cores. If the pinning helper is removed, install a generic or
`baseline+dotprod+fullfp16` build instead so the service remains safe if it
migrates to A78C cores.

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

Manual installation only (back up previous units before overwriting them):

```sh
sudo install -m 0644 deploy/systemd/home-http-transport.service /etc/systemd/system/home-http-transport.service
sudo install -m 0644 deploy/systemd/dnsd.service /etc/systemd/system/dnsd.service
sudo install -m 0644 deploy/systemd/homed.service /etc/systemd/system/homed.service
sudo install -m 0644 deploy/systemd/homed-assistant.service /etc/systemd/system/homed-assistant.service
sudo install -m 0644 deploy/systemd/homed-janitor.socket /etc/systemd/system/homed-janitor.socket
sudo install -m 0644 deploy/systemd/home-http-local.service /etc/systemd/system/home-http-local.service
sudo install -m 0644 deploy/systemd/home-http-connect.service /etc/systemd/system/home-http-connect.service
```

For either fresh installation, once configuration and credentials are ready:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now home-http-transport.service
sudo systemctl enable --now dnsd.service   # optional: homed Wants also pulls it in
sudo systemctl enable --now homed.service
sudo systemctl enable --now home-http-local.service
sudo systemctl enable --now home-http-connect.service   # only after local approval
```

Check that the unprivileged services started and the listener presents the
trusted certificate. On the board, with the local CA installed in the system
trust store:

```sh
sudo systemctl is-active homed.service dnsd.service home-http-local.service
sudo -u homed test -w /var/lib/home
sudo -u home-http-local test -w /var/lib/home-http-local
sudo -u dnsd test -r /etc/dnsd/dnsd.json
curl --fail --resolve localhost:8787:127.0.0.1 https://localhost:8787/healthz
```

Verify the soft dependency and independent lifetime on the board without real
equipment (only service state is touched):

```sh
# homed starts dnsd if it is inactive.
sudo systemctl stop dnsd.service
sudo systemctl restart homed.service
sudo systemctl is-active dnsd.service

# Restarting homed must not stop or restart dnsd.
dnsd_pid_before=$(systemctl show -p MainPID --value dnsd.service)
sudo systemctl restart homed.service
dnsd_pid_after=$(systemctl show -p MainPID --value dnsd.service)
test "$dnsd_pid_before" = "$dnsd_pid_after"
```

If `dnsd` fails, `homed` still starts and keeps running (the unit uses
`Wants=dnsd.service` and `After=dnsd.service`, not `Requires` or `BindsTo`);
systemd retries `dnsd` on failure because `Restart=on-failure`. Inspect
`journalctl -u dnsd.service` and fix `/etc/dnsd/dnsd.json` or the port conflict
before restarting. To roll back a manual installation with a saved
`homed.service.pre-dnsd`, restore the previous unit and remove the new
service/config after preserving a backup:

```sh
sudo cp -a /etc/dnsd/dnsd.json /root/dnsd.json.rollback
sudo systemctl disable --now dnsd.service
sudo install -m 0644 /etc/systemd/system/homed.service.pre-dnsd /etc/systemd/system/homed.service
sudo rm -f /etc/systemd/system/dnsd.service
sudo systemctl daemon-reload
sudo systemctl restart homed.service
```

After pairing and owner enrollment, check that each service can read its own
mode-0600 state, restart the services, then verify offline login and the paired
inventory without re-enrolling. Do not print secret files or enrollment codes.

### Optional Janitor

Off by default. First verify the [resident assistant](#resident-lfm3-omni-assistant)
and [private Space](space.md#optional-janitor) with the connector already
running. Manual binary updates do not install the socket unit; install it
as in section 4 and reload systemd. Schedule a brief interruption to local
chat and remote sessions. Restarting the connector revokes live grants.

1. **Enable the socket.** Close local chat and stop the assistant first:
   systemd may refuse to start the socket while the service is running.
   The worker must start **with the socket already active** to inherit it.

   ```sh
   sudo systemctl stop homed-assistant.service
   sudo systemctl enable --now homed-janitor.socket
   sudo systemctl start homed-assistant.service
   systemctl show homed-assistant.service -p ActiveState -p StatusText -p NRestarts
   stat -c '%U:%G %a' /run/home-janitor.sock
   ```

   Expect `active` and `root:home-http-connect 660`. This private Unix
   socket carries a single stateless OpenAI Chat Completions request and
   streamed response per connection. It uses the board's LFM3-Omni, not an
   external model, HTTP endpoint or CLI. Never give the connector access to
   `/run/homed-assistant/agent.sock`, `local.sock` or the assistant group.

2. **Enable the connector.** Set `HOME_HTTP_JANITOR=1` in
   `/etc/home/home-http-connect.env`, then run:

   ```sh
   sudo systemctl restart home-http-connect.service
   systemctl is-active homed-janitor.socket homed-assistant.service home-http-connect.service
   ```

   Reload Home, check fresh readings and ask a read-only question over
   the existing WSS connection. Neither opt-in authorizes device control.

**Roll back:** remove `HOME_HTTP_JANITOR` from the connector environment.
Restart the connector first to stop requests. Stopping the socket alone
does not close the worker's inherited descriptor; explicitly stop the
worker and socket before disabling it, then restore local chat:

```sh
sudo systemctl restart home-http-connect.service
sudo systemctl stop homed-assistant.service homed-janitor.socket
sudo systemctl disable homed-janitor.socket
sudo systemctl start homed-assistant.service
```

Check that Home still receives updates without Janitor and the local CLI
is available. Do not resubmit a pending action after the reconnect.

### Optional dashboard history

Enable the relevant [Space history switches](space.md#rolling-board-history)
and install the corresponding board drop-ins. The connector's `history.json`
is private to its service account, not part of the controller database.
Set `HOME_HTTP_SHELLY_GRID_CHANNEL` in `/etc/home/home-http-connect.env`
only for an approved meter, matching the Space's channel.

For restart recovery, upgrade the Space, `home-http-connect` and `homed`.
Keep both the controller database and the private connector directory across
restarts. The controller adds a single current sharing identity to SQLite.
If it cannot establish that identity at startup, local control stays available
but remote replication is disabled until storage is repaired and `homed`
is restarted. Older checkpoints lack the required authorization binding.
Do not delete the checkpoint or repeat first-install seeding to work around
an upgrade. A restart cannot recreate lost DNS minutes.

### Recover missing Energy minutes

From the trusted checkout, as the board owner:

```sh
make recover-energy DRY_RUN=1
make recover-energy
```

Both use the same SSH alias and interactive board sudo as `make deploy board`.
The preview reports how many minutes of yesterday's **Europe/Paris calendar
day** have synchronized confirmed meter readings in the controller database,
and how many missing minutes can still be added to the **rolling** Space
window. It does not stop services or change either store. To see the whole
day locally, use **Activity** on the board, choose a meter energy register
and set the two local midnight boundaries. Raw readings normally last 30 days.

Run the second command only to approve sharing those missing Energy minutes
with the current Space viewers. It requires a working, policy-bound checkpoint
and the same approved controller, meter, channel assignment and registers.
It fills gaps only in the last 24 hours plus the chart's two-minute left
margin. It never replaces a measured minute, changes DNS or imports a legacy
cache. No missing samples are estimated. When there is something to add it
briefly stops **only the connector**, revoking live remote grants, and checks
that a fresh checkpoint retains the result after startup. Reload the Space
to check measured coverage. The board confirmation is not a browser receipt.

Board updates check existing authorized Energy history before replacing
executables and check retention after activation. If a scope has changed,
do not force the old data into it. If storage is unavailable or a checkpoint
cannot be decoded, the connector warns rather than overwriting unreadable
state. Repair storage and review the private file before restarting.

### Install the dashboard history drop-ins

```sh
sudo install -D -m 0644 deploy/systemd/home-http-connect-history.conf \
  /etc/systemd/system/home-http-connect.service.d/80-history.conf
```

For DNS, also set `HOME_HTTP_DNS_COUNTERS=/run/dnsd-metrics/counters.json`
in that environment file. Check the [DoT upgrade requirements](#install-and-upgrade)
and validate the installed daemon against your current config before a DNS
restart. Merge existing custom listener IDs or `serve` overrides instead of
overwriting them. Do **not** enable `--query-log` for the dashboard.

```sh
sudo -u dnsd /opt/home/bin/dnsd validate-config --config /etc/dnsd/dnsd.json
sudo install -m 0644 deploy/systemd/dnsd-metrics.conf /etc/tmpfiles.d/dnsd-metrics.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/dnsd-metrics.conf
sudo install -D -m 0644 deploy/systemd/dnsd-dashboard.conf \
  /etc/systemd/system/dnsd.service.d/90-dashboard.conf
sudo systemctl daemon-reload
sudo systemctl restart dnsd.service
```

Every ten seconds the resolver replaces a single group-readable aggregate
in the dedicated runtime directory. The connector does not join `dnsd`'s
group, and `dnsd` gets no access to the connector's state. Missing output
does not stop DNS service. DNS history starts with the first observed
interval; earlier queries cannot be reconstructed from current counts.

**Optional, first installation only:** if `homed` already collected the
approved Shelly meter, an owner can seed up to one day of confirmed,
synchronized Wh counters. The following example is for grid channel **0**.
Use a reviewed, root-owned copy of the utility. It opens SQLite read-only
as `homed`; it does not give the connector access to SQLite or `local.sock`.
Run the seed before enabling history. Use a new staging filename and never
overwrite an existing cache. Skip this step if no meter samples are retained.

```sh
sudo install -m 0755 deploy/seed_meter_history.py /opt/home/bin/seed_meter_history.py
sudo install -d -o home-http-connect -g home-http-connect -m 0700 /var/lib/home-http-connect
sudo -u homed python3 -I /opt/home/bin/seed_meter_history.py \
  --grid-channel 0 --output /run/homed/meter-seed.json &&
sudo install -o home-http-connect -g home-http-connect -m 0600 \
  /run/homed/meter-seed.json /var/lib/home-http-connect/seed.json &&
sudo -u homed rm /run/homed/meter-seed.json
```

Finally run `sudo systemctl daemon-reload` and
`sudo systemctl restart home-http-connect.service`. The connector checks
the seed against the live, authorized registers before using it. To disable,
remove the history settings and drop-ins, reload and restart the affected
services. Keep or securely retire their private state according to local
retention policy.

### Optional DNS query log

**Off by default.** Client names or IPs and requested domains reveal household
activity. Treat this as sensitive local data, not diagnostics. There is no UI.
Only enable it if you trust everyone with journal read access (including root,
`systemd-journal` and users granted access by ACL). Exclude `dnsd-queries`
from log collectors, exports and support bundles.

On Ubuntu with systemd 255, install the namespace policy **before** enabling
`--query-log`. The drop-in replaces `ExecStart` for the supplied single-listener
unit. If you have a custom command, merge the flag into it instead, preserving
all listener IDs and other flags as well as the drop-in's `Wants` and `After`.

```sh
sudo install -m 0644 deploy/systemd/journald@dnsd-queries.conf /etc/systemd/journald@dnsd-queries.conf &&
sudo install -D -m 0644 deploy/systemd/dnsd-query-log.conf /etc/systemd/system/dnsd.service.d/dnsd-query-log.conf &&
sudo systemctl daemon-reload &&
sudo systemctl try-restart systemd-journald@dnsd-queries.service &&
sudo systemctl restart dnsd.service
```

Send a query to the configured listener, then follow the info-level entries:

```sh
sudo journalctl --namespace=dnsd-queries -u dnsd.service -p info -t dnsd-query -o cat -f
```

```text
origin=kitchen type=AAAA domain=example.org cache=hit duration_us=75 outcome=cached
```

`origin` uses a validated name from an existing lease or PTR record, or a
local address label, otherwise the client IP. Logging makes no extra PTR
lookups. `duration_us` measures each client's query through response handoff
in microseconds, not the client's round-trip time.

Each entry costs formatting and a nonblocking datagram. An unavailable or
full socket or journald rate limits can drop entries without blocking DNS.
The separate volatile journal uses an 8 MiB budget, 1 MiB files and 15-minute
retention applied at file rotation, not an exact per-entry expiry. It does
not forward to syslog, the kernel log, console or wall. Ordinary service
diagnostics stay in the default journal.

To disable, remove the drop-in (or undo your custom changes), restart `dnsd`
and stop the namespace. Leave its storage policy in place. Stopping does not
erase existing entries; reboot clears the volatile journal.

```sh
sudo rm /etc/systemd/system/dnsd.service.d/dnsd-query-log.conf &&
sudo systemctl daemon-reload &&
sudo systemctl restart dnsd.service &&
sudo systemctl stop systemd-journald@dnsd-queries.socket systemd-journald@dnsd-queries.service
```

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

- `NoNewPrivileges=yes`. All units have empty
  `CapabilityBoundingSet`/`AmbientCapabilities` except `dnsd`, which keeps only
  `CAP_NET_BIND_SERVICE` so it can bind port 53 after dropping to `dnsd:dnsd`.
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
  `ProtectKernelTunables/Modules/ControlGroups/Logs=yes`, `RestrictSUIDSGID=yes`,
  `LockPersonality=yes`, `RestrictNamespaces=yes`.
- `LimitCORE=0` (no core dumps). `homed` allows writes to `/var/lib/home` and
  `/run/homed` via `ReadWritePaths`; `StateDirectory` makes only the dashboard's
  own persistent state writable to it under `ProtectSystem=strict`. `dnsd` has
  no writable paths and reads only `/etc/dnsd` and the system CA bundle.
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`; `homed` also allows
  `AF_NETLINK` (no raw Bluetooth or packet sockets; BLE uses the system bus).
  `dnsd` uses `AF_UNIX` for `Type=notify` readiness and optional query logging.
- `homed-assistant` has only `AF_UNIX`, a private network namespace and a
  closed device policy permitting read-only opens of the cDSP and system DMA
  nodes above. Only the worker gets the `fastrpc` supplementary group.
  `/run/homed-assistant` is private to the service and its client group.
  It cannot access the controller's state, credentials or command sockets.
- `homed`: `PrivateDevices=yes` (disable unnecessary devices); grant a device
  node explicitly only if a driver genuinely needs one. `UMask=0027`.
- `dnsd.service` uses `Type=notify` and `ExecStartPre=... validate-config`, so
  invalid config fails before any socket bind and systemd waits for `READY=1`
  instead of treating exec as ready. Its restart/failure relationship with
  `homed` is soft (`Wants`/`After` only), as described above.

Board-specific guidance (verify on the actual board):

- **BlueZ system bus:** allow the `homed` user only the required `org.bluez`
  operations via a D-Bus system policy drop-in; do not expose D-Bus to the
  dashboard and do not grant raw Bluetooth privileges. Real BlueZ discovery and
  GetManagedObjects were verified on the board in a user process; the systemd
  D-Bus policy drop-in itself was not installed/verified on the board.
- **Egress/LAN restrictions:** enforce with OS firewall controls (nftables on the
  board): `home-http-connect` may initiate only WSS to the configured Space host
  on port 443; `homed` may reach only owner-approved LAN interfaces/ports for the
  configured drivers. `dnsd` permits `udp`/`tcp` port `53` only from the trusted
  LAN CIDR to its listener address and outbound only to configured router
  endpoints and the encrypted public upstream; never expose recursion to WAN.
  Verify against DNS changes and required Hub/Xet endpoints.
- **io_uring:** the shared Zig I/O backend probes ring creation and falls back to
  standard I/O when unavailable; record kernel, backend, fallback reason and
  operation counts on the target. Do not relax system security or enable polling
  CPUs to force ring availability.

## 7. Restore and backup

See [backup-restore.md](backup-restore.md) and [restore-drill.md](restore-drill.md).
Back up `/var/lib/home/homed.db` (SQLite online backup) and the archive spool;
keep `/var/lib/home/homed.secrets`, the dashboard credential state and offline
recovery keys separate. Back up `/etc/dnsd/dnsd.json` (and any optional
`/etc/dnsd/blocklist.bin`) before editing it; `dnsd` has no persistent state of
its own.

## Building and publishing packages

Use a full Git checkout with tags. The package build uses `git archive HEAD`,
not local edits or binaries left in `zig-out`. On an Ubuntu build host install
Zig 0.17.1 and rustup, then from the repository root:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends apt-utils build-essential ca-certificates clang cmake dpkg-dev git gnupg jq libclang-dev llvm ninja-build perl
rustup toolchain install --profile minimal --component rustfmt --target aarch64-unknown-linux-musl
make test-apt
make debs
```

Rust is pinned to 1.100.0. The cross-build uses Zig's C compiler and
`llvm-strip`. `make test-apt` uses local fixtures, not a board or publication
credentials. `make debs` puts both packages in `zig-out/debs/`; `make deb-homed`
and `make deb-dnsd` build one in the corresponding `zig-out/<target>/`.
Each target replaces its own output directory.

The default is `beta`: `X.Y.Z+beta.COUNT.gSHA` uses the highest reachable
stable version (initially `0.0.0`), first-parent count and abbreviated commit.
`CHANNEL=release RELEASE_TAG=v1.2.3 make debs` instead builds version `1.2.3`;
substitute an exact `vX.Y.Z` tag pointing at `HEAD`. A branch push, including
one at a tagged commit, never selects `release`.

For a **local signed repository**, export `GNUPGHOME` pointing to a private
mode-0700 directory containing the archive signing key, and export its full
primary `APT_SIGNING_FINGERPRINT`. Use `make apt-beta` or
`RELEASE_TAG=v1.2.3 make apt-release`. These build both packages and sign
`zig-out/apt-beta/repo/` or `zig-out/apt-release/repo/` without uploading.
Subsequent builds keep older signed versions in the local pool. Do not
replace a published version with different bytes; build a new revision.

Only the authorized publisher needs `pipx install 'huggingface_hub==2.8.0'`
and `hf` on `PATH`. Supply a dedicated, owner-authorized `HF_TOKEN` through
the secret environment, scoped to writing the existing public Space
`mfuntowicz/ppa-ubuntu-homed` only. Never reuse the private connector token.
With the same signing environment, `make publish-beta` or
`RELEASE_TAG=v1.2.3 make publish-release` builds, signs and publishes there.
Keep keys and tokens out of the checkout, command arguments, output and logs.

For GitHub Actions, protect `main` and release tag creation, and restrict the
`apt-publish` environment to those trusted refs. Only allow reviewed code to
use it. Set environment secrets `APT_SIGNING_KEY` (ASCII-armored private key
usable for noninteractive signing) and `HF_TOKEN`. Set the **repository
variable** `APT_SIGNING_FINGERPRINT` last and distribute that fingerprint
independently to clients. Without the variable the workflow produces package
artifacts only. Each push to `main` queues a beta; only a stable tag push queues
a release. The separate publishing job imports the key into a temporary
`GNUPGHOME` and signs the build artifacts. Neither secret is available to the
build or tests.

# dnsd operator runbook

This runbook describes the **manual** deployment, validation, canary and
rollback procedure for the `dnsd` caching/filtering forwarder. It is an
operator checklist, not evidence that a router, a board or a household network
has been tested. Commands below use placeholders; replace them only after the
inventory has been reviewed. Never paste production credentials or unredacted
client inventories into a report.

## 1. Deployment invariant and safety boundary

**The router owns DHCP on every VLAN.** The router continues to allocate leases
and advertises the reachable `dnsd` addresses directly to clients. `dnsd` does
not run a DHCP server, does not claim leases, and does not automatically change
router configuration. There are **no automatic router changes** in this
procedure.

The automated build, unit tests and benchmark use synthetic fixtures and
loopback-only or in-process transports. They do not open production listeners,
send public traffic, change DHCP, alter RA/DHCPv6 state, or require root. A
production listener on UDP/TCP 53 is a separate, explicitly authorized action.

Keep these trust boundaries explicit:

- The listener and trusted source prefix identify the client view. A client
  supplied subnet option never establishes identity.
- A reverse address or forward suffix selects a permitted destination. The
  source VLAN controls which destinations that client may use.
- Inter-VLAN visibility is default-deny. A shared suffix requires explicit
  per-view routes and proven router view enforcement; if the router cannot
  enforce separate views, restrict the suffix to trusted views.
- PTR and hostname strings are display hints, not proof of device ownership.
  Address reuse, IPv6 privacy addresses and duplicate hostnames must not merge
  histories or transfer exceptions.
- `home.arpa.` is handled according to RFC 8375. Do not claim DNSSEC validation
  or set AD on synthesized answers. `.local.` stays on mDNS and is not sent to a
  unicast public resolver.

## 2. Evidence labels: tested versus missing hardware

Every report and handoff must separate these categories:

| Evidence class | What it proves | What it does not prove |
| --- | --- | --- |
| Fixture/unit/integration | Deterministic wire, routing, cache, policy, recovery and loopback behavior | Real router behavior or target throughput |
| Host-native benchmark | Measured in-process operation samples on the recorded host, with source/config/fixture digests | Live UDP/TCP/TLS, board thermals, soak or VLAN isolation |
| Target-board benchmark | Measurements on the recorded board, kernel, governor and toolchain | Live client rollout unless canary evidence is attached |
| Live VLAN canary | One authorized client per VLAN with the recorded A/AAAA/PTR, isolation and attribution checks | Household-wide coverage or a second board |
| Soak | Sustained target run with loss, tail latency, memory, queues and errors recorded | Any interval or hardware not actually run |
| Rollback drill | Original resolvers/lifetimes saved, restored and clients revalidated | A future router change that has not been rehearsed |

Missing hardware or an unexecuted check is `NOT RUN` or `BLOCKED`, never a
silent PASS. A workstation-only benchmark is not a release-qualified G6
hardware measurement. Do not estimate a percentile, throughput, soak duration,
memory bound or router result.

## 3. Inventory before touching clients

Make a per-VLAN inventory and attach it to the change record. The template at
`docs/config.template.json` is the placeholder starting point.

| Field | VLAN 1 | VLAN 2 | VLAN 3 |
| --- | --- | --- | --- |
| View name / VLAN ID | `<view-name-vlan10>` / `<vlan10-id>` | `<view-name-vlan20>` / `<vlan20-id>` | `<view-name-vlan30>` / `<vlan30-id>` |
| Trusted IPv4 client prefix | `<vlan10-client-ipv4-cidr>` | `<vlan20-client-ipv4-cidr>` | `<vlan30-client-ipv4-cidr>` |
| Trusted IPv6 client prefix | `<vlan10-client-ipv6-cidr>` | `<vlan20-client-ipv6-cidr>` | `<vlan30-client-ipv6-cidr>` |
| Client-facing dnsd address(es) | `<dnsd-listen-ipv4-vlan10>`, `<dnsd-listen-ipv6-vlan10>` | `<dnsd-listen-ipv4-vlan20>`, `<dnsd-listen-ipv6-vlan20>` | `<dnsd-listen-ipv4-vlan30>`, `<dnsd-listen-ipv6-vlan30>` |
| Listener/interface | `<ingress-interface-vlan10>` | `<ingress-interface-vlan20>` | `<ingress-interface-vlan30>` |
| Local suffix | `<vlan10-local-suffix>` | `<vlan20-local-suffix>` | `<vlan30-local-suffix>` |
| Router DNS endpoint and port | `<router-vlan10-ipv4-endpoint>` / `<router-vlan10-dns-port>` | `<router-vlan20-ipv4-endpoint>` / `<router-vlan20-dns-port>` | `<router-vlan30-ipv4-endpoint>` / `<router-vlan30-dns-port>` |
| Allowed views/destinations | `<view-name-vlan10>` and explicitly approved peers | `<view-name-vlan20>` | `<view-name-vlan30>` |
| Stable address and firewall rule reference | `<stable-address-and-fw-vlan10>` | `<stable-address-and-fw-vlan20>` | `<stable-address-and-fw-vlan30>` |
| Canary client (one only) | `<canary-client-vlan10>` | `<canary-client-vlan20>` | `<canary-client-vlan30>` |
| A/AAAA/PTR coverage evidence | `<coverage-record-vlan10>` | `<coverage-record-vlan20>` | `<coverage-record-vlan30>` |
| Lease registry/epoch evidence | `<lease-evidence-vlan10>` | `<lease-evidence-vlan20>` | `<lease-evidence-vlan30>` |

For every VLAN, record whether the router answers **A, AAAA and PTR** for real
leases from the exact source address used by `dnsd`. DHCP service alone does
not prove DNS coverage. Some routers expose only one direction or one DNS
view. Record missing coverage explicitly; a missing PTR means unknown identity,
never an invented hostname. Use trusted lease integration where available and
keep the mapping time-bounded and epoch-scoped.

Also inventory:

- Every intentionally shared suffix, its views, endpoint, and proof of router
  view enforcement. Reject equally specific conflicting destinations.
- Globally routable internal prefixes as well as RFC 1918/ULA prefixes, locally
  served reverse zones, `home.arpa.` and reverse-only networks without a suffix.
- Actual IPv6 RA and DHCPv6 behavior, advertised lifetimes, privacy addresses,
  source NAT, DNS interception and any proxy that could collapse client source
  addresses.
- Host port conflicts and every local listener address, including wildcard
  aliases, so no upstream can target the service itself.

## 4. Offline validation and stable addressing

Replace placeholders in a copy of the template, then run the offline semantic
check. A JSON syntax check alone is not route validation.

```sh
python3 -m json.tool <config-path>
dnsd config validate --offline --config <config-path>
dnsd route explain --read-only --config <config-path> \
  --view <view-name> --source <client-ip> --qname <query-name> --qtype <A|AAAA|PTR>
```

The semantic validation and route explanation interfaces must be offline and
read-only: no sockets, no production listener, no DNS traffic, no router
changes. They must reject unresolved placeholders, missing CIDR, self-targets,
ambiguous trusted prefixes, public catch-alls and equally specific route
conflicts. Save the validated configuration and its digest.

Give `dnsd` a stable address per intended listener. On the host/firewall:

1. Permit client UDP/TCP 53 only from the intended trusted networks and
   listener interfaces. Do not expose recursion to WAN or unknown ingress.
2. Permit `dnsd` to reach only the configured router DNS endpoints and public
   upstreams, including their configured ports. Router plaintext DNS is only
   for explicitly configured LAN endpoints; public upstreams use authenticated
   encrypted DNS (DoT or DoH) with explicit bootstrap and certificate identity,
   and never cleartext fallback.
3. Prevent router DNS interception, source NAT and proxying from collapsing
   distinct client source addresses. If clients share one proxy address,
   reporting must show one clearly labelled aggregate, not fake per-host data.
4. Check host port conflicts and keep local router misses from returning to
   `dnsd`. Reject upstream targets equal to any local listener, including
   wildcard-bind aliases.
5. Keep the old resolver reachable during transition. A second advertised
   resolver must enforce equivalent filtering and local routes, or filtering
   will be inconsistent.

### Encrypted public upstream selection (FDN example)

Use exactly one encrypted public transport per deployment. The checked-in
[`fdn-doh.config.json`](fdn-doh.config.json) selects DoH over HTTP/2 to
`ns0.fdn.fr` (`80.67.169.12:443`, path `/dns-query`); `ns1.fdn.fr` and FDN DoT
are documented alternates. Validate the selected configuration and route
offline before binding any listener:

```sh
dnsd validate-config --config dnsd/docs/fdn-doh.config.json
dnsd explain-route --config dnsd/docs/fdn-doh.config.json \
  --source 127.0.0.1 --listener-id 1 --qname example.org --qtype A
```

DoH uses the vendored `httpx.zig` native TLS 1.3 client with ALPN `h2` and
HTTP/2; the local patch in `vendor/httpx` adds ECDSA P-384 CertificateVerify
verification required by FDN's certificate. If ALPN does not negotiate `h2`,
the client retries once with the bounded HTTP/1.1 DoH path over authenticated
std TLS; it never falls back after sending an HTTP/2 request or downgrades to
cleartext. DoQ has contract and validation support only and fails closed at
runtime because no QUIC stack is present. Raw UDP/TCP upstream I/O and TCP
connects use the shared `home_io.IoService` (`io_uring` when probed and
supported; bounded fallback otherwise); TLS record I/O remains library-managed.
Never configure a cleartext fallback for an encrypted public upstream.

## 5. Direct router and dnsd validation

Run these checks from the source address/network used by the service and from
one authorized canary client per VLAN. Replace every placeholder. The expected
result is a real observation, not an assumed response.

### Direct router contract (no dnsd in the path)

```sh
# Forward A and AAAA, including TCP framing where supported.
dig @<router-ip> -p <router-port> <local-fqdn> A +noall +answer
dig @<router-ip> -p <router-port> <local-fqdn> AAAA +tcp +noall +answer

# Reverse lookup for an actual lease; also check an IPv6 lease if configured.
dig @<router-ip> -p <router-port> -x <lease-ip> +noall +answer
dig @<router-ip> -p <router-port> -x <lease-ipv6> +noall +answer

# A name with no lease and an address with no PTR must retain the router's
# actual NXDOMAIN/NODATA/no-answer behavior; never infer a hostname.
dig @<router-ip> -p <router-port> <unknown-local-fqdn> A +noall +answer +comments
dig @<router-ip> -p <router-port> -x <unleased-ip> +noall +answer +comments
```

Record the exact response, TTL/SOA for negative answers, destination endpoint,
source address, transport and any missing direction. Verify forward and reverse
independently. If the router cannot answer a local miss itself or terminates it
incorrectly, stop and resolve that router contract before canary expansion.

### Through dnsd, before DHCP/RA changes

Start only the explicitly authorized lab/canary listener. Do not change any
client's resolver yet.

```sh
# Forward and reverse through the canary listener.
dig @<dnsd-ip> <local-fqdn> A +noall +answer
dig @<dnsd-ip> <local-fqdn> AAAA +tcp +noall +answer
dig @<dnsd-ip> -x <lease-ip> +noall +answer
dig @<dnsd-ip> -x <lease-ipv6> +noall +answer

# Warm lookup: repeat and compare cache outcome/TTL aging without treating a
# client transaction ID as a cache key.
dig @<dnsd-ip> <local-fqdn> A +noall +answer
dig @<dnsd-ip> <public-name> A +noall +answer

# Local negative answer and protected namespace: retain NXDOMAIN/NODATA/SOA;
# never turn a temporary router outage into a synthesized NXDOMAIN.
dig @<dnsd-ip> <unknown-local-fqdn> A +noall +answer +comments
dig @<dnsd-ip> <protected-reverse-name> PTR +noall +answer +comments

# Allowed and forbidden cross-VLAN checks from the same canary view.
dig @<dnsd-ip> <allowed-peer-local-fqdn> A +noall +answer +comments
dig @<dnsd-ip> <forbidden-peer-local-fqdn> A +noall +answer +comments
```

Correlate every result with the route decision, recorded upstream destination,
port, family and packet counters. Check retries, TCP fallback and background
lookups as well as the first packet. A protected name or private reverse must
never reach the public fixture or a public resolver.

For reporting attribution, use two distinct client source addresses behind the
same gateway, then repeat through one proxy address. The first case must show
two hosts; the second must show one aggregate. Verify that a reassigned address
cannot inherit a previous device's pause or exception.

For pause/resume verification, use an authorized short test pause and record
its committed deadline:

```sh
# Use the service's authenticated control interface, not a raw model-generated
# socket message. Replace the operation with the deployed typed command.
dnsd control pause --scope <device-or-global-scope> --duration 120s --confirm <confirmation-token>
dig @<dnsd-ip> <blocked-name> A +noall +answer
# After the committed deadline has passed (check the readback, do not assume):
dnsd control status --scope <device-or-global-scope>
dig @<dnsd-ip> <blocked-name> A +noall +answer
```

Verify 0, just-before and at-expiry behavior using the service clock/evidence,
and verify that an expired command cannot extend a pause. Client DNS caches,
existing connections and applications can outlive a policy change.

## 6. One-client-per-VLAN canary

The initial canary is exactly one authorized client on each VLAN, with no DHCP
or RA changes until the direct checks above pass. For each canary client record:

- View/VLAN, redacted client identifier, source IPv4/IPv6, listener and lease
  epoch.
- A, AAAA and PTR for a real lease; forward and reverse independently.
- Allowed cross-VLAN lookup and forbidden cross-VLAN lookup, including the
  exact expected REFUSED/visibility result.
- Repeated warm lookup, local negative result, and protected-name/public-leak
  assertion.
- Authorized two-minute pause/resume or the documented equivalent check,
  including readback of the committed deadline.
- Host/VLAN/global reporting attribution and freshness, including the empty
  denominator behavior for ratios.
- Public resolution while the router is unavailable, and local resolution while
  WAN is unavailable but the router is reachable, where the lab setup permits.

A canary client using its own encrypted DNS (DoH/DoT/DoQ), VPN or application
resolver can bypass DNS-based filtering. Record that limitation; do not claim
that `dnsd` controls such traffic.

## 7. DHCPv4 option 6 and IPv6 RA/DHCPv6 DNS changes

Only an explicit operator may change resolver advertisements. `dnsd` and CI
must not make these changes automatically.

Before changing anything, save the original values and their timestamps:

- DHCPv4 option 6 resolver list for each VLAN.
- IPv6 RA RDNSS list and lifetime (RFC 8106).
- DHCPv6 DNS server list and related lifetimes (RFC 3646), if used.
- Existing secondary resolver behavior, lease renewal settings and router
  rollback method.

For each VLAN, advertise only the reachable `dnsd` address through **DHCPv4
option 6** and the appropriate **IPv6 RA RDNSS and/or DHCPv6 DNS** settings.
Keep the router as DHCP server. Do not advertise an unreachable address or a
second resolver with different filtering/local-route behavior without recording
the inconsistency risk.

Use staged expansion:

1. Save originals and validate the offline configuration.
2. Canary one client per VLAN and obtain explicit operator approval.
3. Change only the canary scope's DHCPv4 option 6 and/or IPv6 RA RDNSS/DHCPv6
   DNS settings by the operator's normal router procedure.
4. Renew the canary lease and verify the addresses clients actually installed,
   including RA RDNSS/DHCPv6 lifetimes and stale old resolvers.
5. Repeat A/AAAA/PTR, local/public, allowed/forbidden, warm/negative and
   reporting checks. Confirm lease renewal and stable source attribution.
6. Expand to the next VLAN or client group only after explicit approval. Keep
   the previous resolver available during the transition.

## 8. Rollback procedure and drill

Rollback is an operator action, never an automatic router mutation.

1. Use the saved record to restore the original DHCPv4 option 6 resolver list,
   IPv6 RA RDNSS list/lifetime and DHCPv6 DNS list/lifetimes for each affected
   VLAN. Restore any original secondary resolver behavior.
2. Keep the old service reachable until clients have renewed and the original
   advertisements are observed. Do not delete evidence or change firewall
   rules before the resolver restoration is verified.
3. Renew each test client's DHCPv4 lease and IPv6 configuration. Flush only the
   client-side caches needed for the drill; document that other clients and
   applications may retain old answers.
4. Verify direct local A/AAAA/PTR and public resolution, plus the previous
   forbidden/allowed behavior. Confirm that no client still uses the removed
   `dnsd` address unexpectedly.
5. Record operator, UTC time, saved originals, restored values, renewed
   clients, local/public verification and whether the old service remained
   reachable. The G7 evidence must explicitly state
   `automatic_router_changes=false`.

A single board is an outage risk: if it fails, clients using only its address
can lose DNS. A physically independent second instance needs equivalent policy,
local routes, storage/recovery behavior and its own canary evidence. Do not
advertise two resolvers merely to create an illusion of redundancy.

## 9. Measurements, gates and release evidence

Run the gate commands from the `dnsd` build integration, retaining JSON reports
and human summaries. The required interface is:

| Gate | Command | Required evidence |
| --- | --- | --- |
| G0 harness | `zig build gate-check` | Manifest IDs, negative controls and baseline schema |
| G1 pure logic | `zig build test` | Wire/routes/cache/policy/counters/snapshot suites in Debug and ReleaseSafe |
| G2 network | `zig build test-integration` | Loopback UDP/TCP/TLS, views, isolation and attribution |
| G3 defensive | `zig build test-security` and `zig build fuzz-smoke` | Rejection, bounds, authorization, privacy and parser regressions |
| G4 recovery | `zig build test-recovery` | Crash/restart/clock/resource/update/disconnected-service checks |
| G5 product | `zig build test-home` | Deterministic home/voice peers and installed-component integration separately |
| G6 measurement | `zig build bench -Doptimize=ReleaseFast` | Raw samples, p50/p95/p99, throughput, correctness, digests and target hardware fields |
| G7 release | `zig build release-check` | Matching G0-G6 reports, soak, live VLAN canary, rollback drill and runbook |

The host-native driver is `tools/bench.zig`. It uses fixed seeds and synthetic
fixtures, runs warm/cold/mixed/coalesced/denied/local-router/IPv6/
swap-under-load cases with an open-loop offered-load model, and emits raw
samples plus a human summary. It does not claim live network or target-board
results. On a host without a verified Ventuno device-tree model it reports the
G6 result as BLOCKED while retaining measurements for inspection.

Example report invocation (from the `dnsd` directory, after build wiring):

```sh
mkdir -p reports
zig build bench -Doptimize=ReleaseFast -- \
  --output reports/g6.json --samples reports/g6.samples.jsonl --source-root . \
  --config <same-validated-config-used-by-gates.json> \
  --fixture <same-benchmark-fixture.txt>
python3 tools/release_report.py --reports reports \
  --source-root . --runbook docs/runbook.md \
  --format both --json-output reports/release-summary.json
```

`release_report.py` distinguishes PASS, FAIL, BLOCKED and NOT RUN. It rejects
missing or stale reports, source/config/fixture digest mismatches, zero tests,
missing samples/metrics, uncaught negative controls, unexpected skips and
blocked gates. It will not return PASS unless G0-G7 are all PASS and the G7
report includes:

- A target-hardware soak of at least 72 hours with zero unexplained loss and
  recorded p99, artifact path/digest, target and completion timestamp.
- Live VLAN canary evidence with one authorized client per VLAN and all
  required A/AAAA/PTR, allowed/forbidden, warm, local-negative, resume and
  attribution checks marked PASS. AAAA may be `NOT CONFIGURED` only when the
  VLAN record explicitly sets `ipv6_configured=false` and supplies `aaaa_reason`.
- A rollback drill with saved original resolvers/lifetimes, restored settings,
  renewed clients, local/public verification, old-service reachability and
  explicit operator approval.
- A non-empty runbook whose digest matches this document and whose DHCP,
  canary, RDNSS and rollback sections are present.

The exact G7 evidence contract is intentionally explicit. These are fields to
fill from real observations, not values to copy as a claimed result:

- `release_evidence.soak`: `status`, `duration_hours`, `loss_count`,
  `hardware_verified`, `target`, `artifact`, `digest`, `completed_at`.
- `release_evidence.live_vlan_canary`: `status`, `hardware_verified`,
  `operator`, `completed_at`, `artifact`, `digest`, and non-empty `vlans`.
  Each VLAN entry needs `view`, positive `vlan_id`, redacted `client`, and a
  `checks` object containing `a`, `aaaa`, `ptr`, `allowed_cross_vlan`,
  `forbidden_cross_vlan`, `warm`, `local_negative`,
  `resume_after_two_minutes`, and `reporting_attribution`. If AAAA is
  `NOT CONFIGURED`, also record `ipv6_configured=false` and `aaaa_reason`.
- `release_evidence.rollback`: `status`, `operator`, `drill_at`,
  `original_resolvers_saved`, `original_lifetimes_saved`, `restored`,
  `clients_renewed`, `local_resolution_verified`,
  `public_resolution_verified`, `old_service_reachable`, `operator_approved`,
  and `automatic_router_changes`.
- `release_evidence.runbook`: `status`, safe relative `path`, and `digest`.
- `measurements.metrics`: numeric `soak_hours`, `loss_count`, and `p99_ms`;
  the first two must agree with the soak record. All canary checks and the
  three evidence object statuses must be `PASS` only after the corresponding
  real checks have completed.

The release checker validates evidence; it never switches DHCP, starts a live
rollout or substitutes a lab fixture for hardware evidence. Soak and live
canary artifact paths must resolve to real files relative to the G7 report (or
`--artifact-root`) and match their recorded digests. Retain raw samples,
configuration/source/fixture/dataset digests, toolchain, kernel, board,
governor, thermal and memory fields with every measurement. Label rejected
candidates, noise, unrun cases and unverified hardware separately.

## 10. Current handoff limitation

This document and the accompanying tools do not assert that a physical router,
Ventuno Q board, household VLAN or live client has been tested. Until the
corresponding reports are attached, those items remain missing/unverified and
G7 must not pass. A lab build can proceed only to a separately authorized
canary; it is not household-wide deployment approval.

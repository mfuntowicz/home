# dnsd

`dnsd` is a Zig caching and filtering DNS forwarder for the home network. The
repository separates pure wire/routing/cache/policy/reporting logic from
sockets, clocks, persistence and control so the core can be tested with
fixtures on a workstation. The deployment target is Linux AArch64 on an
Arduino Ventuno Q; host-native tests and benchmarks must not require real
hardware.

## Safety and scope

The existing **router owns DHCP on every VLAN**. `dnsd` does not implement a
DHCP server and never automatically changes a router, a live network, or a
production listener. Automated tests use synthetic fixtures, deterministic
clocks/transports and loopback-only or in-process I/O. No public traffic,
production secrets or root privileges are needed for the pure suites.

Conditional forwarding and VLAN isolation are V1 requirements. Requester view
selection is separate from destination selection: trusted ingress/source
prefixes identify a view, while reverse addresses and forward suffixes select
an authorized router or public destination. Inter-VLAN visibility is
default-deny. Shared suffixes require explicit per-view routes and proven
router view enforcement; an unenforced shared namespace is restricted to
trusted views.

See:

- [`docs/config.template.json`](docs/config.template.json) for the
  placeholder-only per-VLAN configuration template, shared-suffix constraints
  and offline/read-only command placeholders.
- [`docs/runbook.md`](docs/runbook.md) for inventory, A/AAAA/PTR validation,
  firewall rules, one-client-per-VLAN canary, explicit DHCPv4 option 6 and IPv6
  RA RDNSS/DHCPv6 DNS changes, staged expansion and rollback.
- [`tools/bench.zig`](tools/bench.zig) for the deterministic host-native
  benchmark driver.
- [`tools/release_report.py`](tools/release_report.py) for release evidence
  validation. It uses only the Python standard library and the adjacent
  stdlib-only `tools/gate.py` validator.

## Encrypted public upstreams

Public forwarding supports DNS-over-TLS (`transport: "tls"` / `"dot"`,
normally port 853) and DNS-over-HTTPS (`transport: "doh"`, default path
`/dns-query`). Both require an explicit IP bootstrap address and
`tls_server_name`; certificate and hostname verification use the system CA
bundle. DoH uses the vendored `httpx.zig` native TLS 1.3 client and HTTP/2
transport with ALPN `h2` (including ECDSA P-384 server certificates), and
falls back to the bounded HTTP/1.1 POST path only when ALPN does not
negotiate `h2`. Raw UDP/TCP upstream exchanges and TCP connects use the shared
`home_io.IoService` (`io_uring` when the kernel supports it, bounded fallback
otherwise); TLS record I/O stays in the TLS library.

DNS-over-QUIC is represented in the transport/configuration contract as
`transport: "doq"` with the same encrypted validation and length-prefixed
framing rules, but this build contains no QUIC stack: runtime attempts fail
closed with `unsupported_transport`, never falling back to UDP, TCP or DoT.

The checked-in [`docs/fdn-doh.config.json`](docs/fdn-doh.config.json) selects
the single supported FDN transport: DoH over HTTP/2 to `ns0.fdn.fr`
(`80.67.169.12:443`, path `/dns-query`). `ns1.fdn.fr` and FDN DoT are
documented alternatives; select exactly one encrypted path per deployment.

Validate and inspect the route before starting a listener:

```sh
zig build dnsd -Doptimize=ReleaseFast
zig-out/bin/dnsd validate-config --config dnsd/docs/fdn-doh.config.json
zig-out/bin/dnsd explain-route --config dnsd/docs/fdn-doh.config.json \
  --source 127.0.0.1 --listener-id 1 --qname example.org --qtype A
```

## Gate interface

Only `PASS` satisfies a gate. `FAIL`, `BLOCKED`, and `NOT RUN` are retained as
distinct outcomes; a missing hardware run is never converted into a pass.
Build integration must provide these targets without empty or unconditional
pass commands:

| Gate | Command | Evidence |
| --- | --- | --- |
| G0 · Harness | `zig build gate-check` | Manifest IDs, caught negative controls, baseline schema and retained initial red report |
| G1 · Pure logic | `zig build test` | Wire, routes, cache, policy, counters and snapshot suites in Debug and ReleaseSafe |
| G2 · Network | `zig build test-integration` | Loopback UDP/TCP/TLS transactions, views, isolation and attribution |
| G3 · Defensive | `zig build test-security` and `zig build fuzz-smoke` | Rejection, bounds, peer authorization, privacy and parser regressions |
| G4 · Recovery | `zig build test-recovery` | Crash/restart, clock, resource pressure, update rollback and disconnected-service checks |
| G5 · Product | `zig build test-home` | Deterministic home/voice peers, then separately installed components |
| G6 · Measurement | `zig build bench -Doptimize=ReleaseFast` | Raw samples, p50/p95/p99, throughput, correctness checks, digests and target hardware fields |
| G7 · Release | `zig build release-check` | Matching G0–G6 reports, target soak, live VLAN canary, rollback drill and runbook |

G7 validates evidence only. It never switches DHCP or starts a rollout. A lab
build may proceed to a separately authorized canary while G7 remains pending;
it is not household-wide approval.

## Provisioning a DNS blocklist

The default build includes no third-party list. Neither the build, the tests
nor the daemon fetch feeds. From the repository root, an operator can run:

```sh
zig build blocklistc -Doptimize=fast
zig build test-blocklist
work=$(mktemp -d)
python3 dnsd/tools/blocklist_provider.py \
  --providers dnsd/blocklists/providers.json --cache-dir "$work/cache" \
  --output "$work/dns.bin"
zig-out/bin/blocklistc validate "$work/dns.bin"
zig-out/bin/blocklistc bench "$work/dns.bin"
zig build dnsd -Doptimize=fast -Ddnsd-blocklist="$work/dns.bin"
zig-out/bin/dnsd validate-config --config dnsd/tests/fixtures/gate_config.json
```

Only the Python provisioning command above accesses the network. Add
`--offline` to use local `CACHE/<name>.txt` files instead. Use a private cache:
on first offline import the raw files are trusted unless the manifest specifies
a lowercase `sha256` pin. Subsequent offline imports check the cached URL,
size and SHA-256 against `CACHE/<name>.txt.json`. The tool uses Python 3.9+
and the standard library. Override the host compiler with `--blocklistc PATH`.
An online refresh uses HTTPS with a 30-second socket timeout and refuses
downgrade redirects. Failed downloads or compilation do not replace the output.

Copy the [provider manifest](blocklists/providers.json) to select lists with
`enabled`, change URLs, or add providers (up to 64). Names are unique, safe
filename stems. Include license and provenance for each provider. The initial
lists are [HaGeZi's](https://github.com/hagezi/dns-blocklists); review their
[GPLv3 terms](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE)
before redistributing a snapshot or a binary containing it. The Ultimate list
can break services; test your chosen combination before deployment.

Only `adblock` / `subtree` feeds are merged. `blocklistc compile --format
adblock --input FILE --output SNAPSHOT` accepts blank lines, `[Adblock Plus]`,
`!` comments and `||domain^` rules. A rule blocks the domain and whole-label
descendants, not a string prefix. Case and a final dot are normalized;
duplicates collapse. Exceptions, options, regexes, cosmetic rules and invalid
domains reject the entire input. Plain and hosts inputs remain separate
`blocklistc` formats. Limits are 8 MiB per provider, 16 MiB merged, 1,024
bytes per line, 2 million input rules and 64 MiB per snapshot.

`CACHE/merged.adblock` contains the exact compiler input, in provider-name
order. `SNAPSHOT.json` records upstream versions, sizes and hashes alongside
the merged source and snapshot identities. `-Ddnsd-blocklist=SNAPSHOT` embeds
the snapshot and requires that adjacent JSON file. For a manually compiled
snapshot supply `name`, `version`, `license`, `provenance` (1–128 printable
UTF-8 bytes each), `source_sha256` (hex SHA-256 of compiler input) and
`snapshot_digest` (the `digest=` value from `blocklistc validate`, **not** the
whole-file SHA-256). Keep the source, manifest and metadata for reproducibility.
Digests detect mismatches, not authenticity; use trusted build inputs.

`validate-config` reports the embedded identity and active counts. Embedded
bytes are validated before any runtime replacement or socket bind. A valid
JSON `blocklist_path` supersedes the embedded list; an invalid configured
path or corrupt baseline prevents startup. A rejected live update preserves
the last known good list. Omit `blocklist_path` to use only the embedded
baseline without deploying any list files.

For Ventuno, cross-build with the host-generated snapshot:

```sh
zig build dnsd blocklistc -Dtarget=aarch64-linux -Doptimize=fast \
  -Ddnsd-blocklist="$work/dns.bin" --prefix "$work/arm"
```

Copy `arm/bin/blocklistc` and `dns.bin` to the board and run
`./blocklistc bench dns.bin`. It checks exact and subtree results against
the sorted v1 search, then times both methods on the same mixed set of hits,
descendants, near matches and misses. It reports mean nanoseconds per query,
snapshot size and index overhead. This is a lookup microbenchmark, not a G6
result. Old v1 snapshots remain readable; recompile them to generate v2 indexes.

## Benchmarks and reports

`tools/bench.zig` exercises the landed pure modules with a fixed-seed,
interleaved-repetition workload set:

- warm and cold cache paths;
- mixed cache/policy/route traffic;
- coalesced leader/follower completion with per-client metadata checks;
- policy and view denial;
- local-router forward/reverse routing;
- IPv6 forward/reverse and visibility checks;
- route-generation swap under load with protection/recheck assertions.

The open-loop model assigns deterministic virtual arrival deadlines from the
offered QPS and measured operation service times. It records p50/p95/p99,
throughput, timeouts, drops, missed deadlines and correctness failures. JSON
contains raw samples, source/config/fixture/dataset digests, seed, build mode,
toolchain, kernel/host, board, governor, thermal and memory fields. A human
summary is printed as well. The driver opens no sockets and makes no router
changes.

The benchmark measures an **in-process** boundary, not live UDP/TCP/TLS
transactions. It reports G6 as `BLOCKED` when the device-tree model does not
verify a Ventuno target, while retaining the host measurements for inspection.
No target-board, soak or hardware claim is inferred from a workstation run.
Use the target-board build and attach independent soak/live evidence for
release qualification.

From the `dnsd` directory, after build integration is present:

```sh
# Produce the G6 report and an optional JSONL raw-sample sidecar.
mkdir -p reports
zig build bench -Doptimize=ReleaseFast -- \
  --output reports/g6.json \
  --samples reports/g6.samples.jsonl \
  --source-root . \
  --config <same-validated-config-used-by-gates.json> \
  --fixture <same-benchmark-fixture.txt>

# Validate all supplied G0-G7 reports and release evidence.
python3 tools/release_report.py \
  --reports reports \
  --source-root . \
  --runbook docs/runbook.md \
  --format both \
  --json-output reports/release-summary.json
```

`release_report.py` checks the baseline schema and manifest, report counts,
zero-test conditions, missing measurements/samples, negative controls,
unexpected skips, blocked gates, stale source/config/fixture/artifact digests,
age, and cross-report digest consistency. A G6 PASS requires target hardware
evidence. G7 additionally requires:

1. A verified-target soak of at least 72 hours, zero unexplained loss, p99 and
   an artifact path/digest.
2. Live VLAN canary evidence for every required check (A, AAAA, PTR,
   allowed/forbidden cross-VLAN, warm, local negative, resume and attribution)
   for one authorized client per VLAN. AAAA may be `NOT CONFIGURED` only with
   `ipv6_configured=false` and a recorded `aaaa_reason`; no other check can be
   silently skipped.
3. A completed rollback drill with original resolvers/lifetimes saved and
   restored, renewed clients, local/public verification, old-service
   reachability and explicit operator approval.
4. A non-empty runbook whose digest matches the checked-out runbook and whose
   DHCP, RDNSS, canary and rollback sections are present.

The release checker exits 0 only for a fully evidenced PASS. Validation FAIL
returns 1; missing/blocked/not-run input returns 2. Soak and live-canary
artifact paths are verified relative to the G7 report by default, or relative
to `--artifact-root` when supplied. It does not fetch feeds, contact a network,
require third-party Python packages, or accept estimates as measurements.

## Development and handoff

The core modules are under `src/`; stable unit/integration identifiers and the
baseline schema are under `tests/`. Keep new behavior fixture-first, bound all
queues/allocations, use fake clocks in tests, and add negative controls for
routing, freshness, snapshot integrity and measurement budgets. Never obtain
expected outcomes from the implementation under test.

For the final handoff, retain machine-readable reports and short human
summaries for every gate, including source/configuration/fixture digests,
toolchain and environment. State the tested routing matrix, counter
reconciliation, voice transaction trace with redacted data, blocklist
comparison, deployment template and rollback result. Separate fixture,
workstation, target-board and live-router evidence, and explicitly list
missing/unverified hardware and the next blocked action.

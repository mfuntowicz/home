# Paired DNS resolver benchmark

Run from the repository root with Python 3.10+ (standard library only). The
first command after `mktemp` uses two synthetic loopback servers. The second
sends real queries to both named endpoints, which may forward them upstream.
Use only with permission. Neither command changes resolver settings or flushes
caches. Use a fresh output directory for each run.

```sh
out=$(mktemp -d "$HOME/.cache/dnsd-pihole-bench.XXXXXXXX")
DNS_BENCH_TEST_OUTPUT="$out/loopback-final" python3 -B dnsd/tests/resolver_bench_test.py -v
python3 -B dnsd/tools/resolver_bench.py \
  --pihole 192.168.1.2:53 --dnsd 192.168.0.209:53 --output "$out/live-final" \
  --seed 2026122401 --rounds 8 --tcp-rounds 2 --timeout-ms 1200 --retries 1 --concurrency 2
```

## Workload

Each transport starts with an `example.org` probe and a separate warmup of
all fixed names and each nonce suffix. Only endpoints returning a valid
NOERROR or NXDOMAIN probe continue on that transport. Exit 0 (`complete`)
means both responded on both transports, not that every answer was correct;
exit 1 (`partial` or `unavailable`) still writes evidence. Endpoint labels do
not authenticate the server software. Loopback results are never LAN or G6
measurements.

All questions are recursive IN A. The five groups in `tools/resolver_bench.py` are:

| Category | Cache intent | Expected result |
| --- | --- | --- |
| `popular` | Repeat eight warmed sites including Google, Cloudflare, GitHub and Wikipedia | Address |
| `sinkhole` | Repeat six ad/tracker candidates, including DoubleClick and Facebook.net | Observe local policy; do not assume blocking |
| `nxdomain` | Repeat fixed missing names under `.invalid`, `iana.org` and `wikipedia.org` | NXDOMAIN |
| `unique_a` | Fresh seeded labels under `github.io` and `wordpress.com` | Wildcard address |
| `unique_nx` | Fresh seeded labels under `iana.org` and `wikipedia.org` | NXDOMAIN |

`series` runs shuffled category blocks; `mixed` shuffles equal counts from
all five groups. For each question, resolver order is randomized and balanced
within the category (±1). `--concurrency 2..8` adds a separate mixed UDP
stage with that many pair workers; omit for serial only. Rounds per group
per stage are bounded to 1–64 UDP and 1–8 TCP. The example measures 140
questions per endpoint plus 46 probes/warmups. The seed reproduces the plan,
not network timing or transaction IDs. Change it for fresh names on another
run. Repeat and unique are intentions, not verified hits/misses: TTLs, shared
upstreams, policy and negative caching can all affect results.

## Reading the evidence

- `raw.jsonl`: one row per logical query, including probes and warmups. Join on
  `pair_id`; `order` is within the pair and `offset_ns` relative to stage start.
  Each attempt uses a new connected socket. Monotonic `latency_ns` includes
  client socket setup, the TCP handshake if applicable, and all retries.
  Each attempt has one 10–3000 ms deadline. Only transport/protocol failures
  retry (0–2); `attempt_errors` and `timeout` include recovered attempts.
  Truncation, mismatched IDs or questions and malformed responses fail the
  attempt; there is no silent UDP-to-TCP fallback.
- `summary.json`: compare matching transport, phase and category, excluding
  probe/warmup. Mean and nearest-rank p50/p95/p99 in ns use NOERROR and
  NXDOMAIN only; other RCODEs and exhausted attempts count toward failure
  rate. `unexpected_answers` counts successful but off-pattern responses.
  Stage QPS is all logical queries divided by wall time across **both**
  endpoints, not individual server capacity. Small-sample tail percentiles
  may be maxima.
- `outcome_pairs` reads Pi-hole then dnsd. `same_answers` compares RCODE and
  normalized A/CNAME/DNAME sets, ignoring TTL, case, order and duplicates.
  `different_rrset` may be ordinary CDN rotation. Check `sinkhole_outcomes`
  by name: `0.0.0.0`, loopback, NXDOMAIN, NODATA and returned addresses are
  distinct. NODATA alone does not establish that a domain was blocked.

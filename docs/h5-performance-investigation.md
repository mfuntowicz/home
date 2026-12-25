# H5 performance investigation track

Status: **H5.1 profiling implementation corrected; corrected r2 capture complete**
(2026-12-25), Ventuno Q (`ventuno-01`, cDSP v75), pinned Q8_0 LFM3-Omni-2B backbone. The original historical capture is preserved separately; the r2 recapture below reflects the strict analyzer, corrected W8 VTCM counter and fixed conversion detector. H4.TEXT/H4.VOICE acceptance remains open/blocked on their missing locked corpora and recordings; H5 is an independent engineering track for the 3,600 tok/s prefill target.

Engineering context: the last H4 candidate measured 155.08 tok/s for a
256-token Q8_0 prefill (1,650.76 ms). The 3,600 tok/s target is 71.1 ms for
256 tokens, a ~23.2x gap. H5.1 measures where that time goes; it does not claim
accuracy, production-default, or H4 acceptance.

## H5.1 instrumentation and gates

- **Opt-in host capture:** `omni_bench --profile-out PATH` profiles each
  post-warmup long prefill and exports the last timed iteration as JSON
  schema 1: `total_ns`, disjoint stage totals in ns, `conversions[]`, and
  `events[]` with contiguous zero-based `seq`, actual `m/k/n`, `dtype`, `path`,
  `wall_ns`, and mandatory host/DSP detail for HMX. Prefill timings are
  captured only inside `benchText`; conversion history spans all backbone
  loads so a later combined-audio repack is detected as a repeated conversion.
  Default runs keep the null-profiler path and existing `--json` stdout schema
  unchanged.
- **DSP method 14:** `HOME_HMX_PROFILE 0x0e030200` (3 inputs + 2 outputs, same
  request/W/X/Y args as method 6) executes the exact method-6 kernel and
  returns the existing 116-byte reply plus 156 bytes of all-u32 stage,
  traffic, timer and HAP power/clock telemetry
  (`dsp/hexagon/hmx/hmx_profile.h`). Method-6 `0x06030200` and its 116-byte
  reply are unchanged; profile mode is opt-in at backend open.
- **H5.1 analyzer/gate:** `tools/ai/h5_profile_analyze.py` checks schema 1
  fields and units (host/stages in ns, DSP in µs), projection shapes, sequence
  and exactly one final N=1 vocabulary head. Stage plus projection wall must
  cover 95–100% of the prefill by default. The upper bound catches overcount;
  totals alone cannot prove interval disjointness. Each HMX text projection
  needs one RPC, three host copies, a complete method-14 reply, a positive
  locked duration, consistent wall times and a successful HAP query set with
  a nonzero clock. Schema 1 retains only the last DSP reply for a multi-RPC
  product, so such products cannot pass this per-invocation gate.
- **Conversion gate:** require exactly one non-repeated prepack with positive
  bytes and duration for a single-model HMX capture. Reject repeated flags
  and duplicate records even if both flags are false. This checks recorded
  conversions within that model, not conversions elsewhere in the process.
  Any gate failure exits non-zero.
- **Throughput:** `--tokens` is the full prompt length from `--long-prefill`.
  The default `0` infers N only for a uniform HMX body with a verified head;
  otherwise `tokens` and `tokens_per_s` are `null`. Supply the count for
  tiled runs, including the CPU comparator (N=16 is not 256 tokens).
  `hmx.dsp` sums only additive fields. `hmx.profile_version` is common to
  all replies, and `hmx.power_values` gives per-value call counts.

### Historical capture results

| Gate | HMX capture | CPU-only capture |
|---|---|---|
| Capture succeeded, schema 1 | PASS | PASS |
| Stage + projection coverage 95–100% | PASS — **99.9838%** (unaccounted 0.278 ms) | PASS — **99.8337%** (unaccounted 6.138 ms) |
| Only required final logits | PASS — exactly one head `128000x2048x1` CPU at seq 153; all 153 body projections `N=256`, no other vocab-size rows | PASS — exactly one head `128000x2048x1` CPU at seq 2448; 2,448 body projections at `N=16` |
| Recorded weight conversions | 1 conversion, `repeated=false` | none (CPU) |
| DSP power/clock query | PASS — `power_get_rc=0` on all 153 RPCs (612 queries) | n/a |
| RPC / host-copy / DSP counters present | PASS | n/a (CPU projections) |

### Corrected recapture (r2, fixed profiler and strict analyzer)

A fresh run directory `/tmp/h5-prof-20261225-r2` was used after rebuilding the DSP library and A78C `omni-bench` (binary SHA-256 `2c8a7038e183239d3e922bf8ee42cabde5029bfc8366d799813bc99ce6f9fe0d`, library SHA-256 `58e41524bd0f42ca12165bc91376265ea45559ade95855efe783c23ce7052951`). The strict analyzer passed both captures:

| Gate / metric | Corrected HMX r2 | Corrected CPU-only r2 |
|---|---|---|
| Capture succeeded, schema 1 | PASS | PASS |
| Stage + projection coverage | **99.9832%** (unaccounted 0.294 ms) | **99.8363%** (unaccounted 6.033 ms) |
| Only required final logits | PASS — one `128000x2048x1` CPU head at seq 153; 153 HMX body calls at N=256 | PASS — one head at seq 2448; 2,448 CPU body calls at N=16 |
| Recorded weight conversions | 1, `repeated=false`; 1,472,457,472 bytes in 1,501,482,784 ns | none |
| DSP power/clock query | 153/153 `power_get_rc=0`, clock 1,497,600,000 Hz, DCVS disabled | n/a |
| Captured total / median | 1,750.996 ms captured; 1,838.116 ms median (139.3 tok/s) | 3,685.303 ms captured/median (69.47 tok/s) |
| HMX projection wall | 1,011.514 ms (153 calls) | n/a |
| HMX host copy / RPC / DSP locked | W 124.616 + X 39.737 + Y 53.946 + finite 57.355 ms; RPC wait 735.575 ms; locked 365.511 ms; outside locked 370.064 ms | 2,449 CPU projections 3,041.940 ms |
| DSP issue-to-drain proxy / remaining locked | 20.829 ms / 344.682 ms (software wall; not hardware utilization) | n/a |
| DSP sync / epilogue / W stage / X pack | 36,310 calls / 6.916 ms; 199.297 ms; 80.063 ms; 50.263 ms | n/a |
| Logical Y VTCM readout (corrected) | 745,717,760 bytes (live Y × K groups) | n/a |
| Stage breakdown | attention_core 307.430, SwiGLU 244.293, short_conv 107.182, LayerNorm 54.563, add 12.852, head 12.029 ms | attention_core 290.923, SwiGLU 207.874, batch_bind 63.073, LayerNorm 38.245, short_conv 27.149, add 9.196 ms |

The r2 run shows ~8% run-to-run slowdown in the profiled median/capture versus historical r1 (and r1 already included method-14 overhead); H5.2A must run paired method-6/method-14 controls and timer calibration before attributing instrumentation cost. The ranking and structural conclusions are unchanged: HMX projection wall is dominated by transport/host copies and DSP epilogue/staging, while CPU attention/SwiGLU/short-conv remain substantial. `y_vtcm_bytes` now counts the W8 K-group accumulator readout (r2: 745,717,760 = live Y bytes × groups); the historical r1 value is preserved as historical undercount.

r2 artifacts (local `/tmp/h5-prof-20261225-r2-local/`, remote `/tmp/h5-prof-20261225-r2/`):

| Artifact | SHA-256 |
|---|---|
| `profile-q8-256-a78c.json` | `978570751a0e4f8752daa7478af203ef69a5c3bbe693dce99d156f4d1166b456` |
| `result-q8-256-a78c.json` | `602643c55c5a97220c256f231dbcd8bd6b0c2296687838bc40def627832dbf11` |
| `profile-cpu-256.json` | `f424f43270372ead6794881c17148cb9f79b570dcd9ed6cdc49987cfddb29e02` |
| `result-cpu-256.json` | `68b8fa5fe801439aa6799869916b677663cc9cdbdd58c7b748b7e4eed7f34611` |
| `analysis-q8-256-a78c.json` | `96c301cbfbff28a775d57ee110ec2092937900eff4ddde6db302d4077da1c7dc` |
| `analysis-cpu-256.json` | `5b0931b65d65797cb35076364c98b71433e0e4202371217f77fa519464df9227` |

### Reproducible Ventuno run

Build target matters: the Ventuno host cores used for CPU work are
Cortex-A78C with dotprod. A baseline `aarch64-linux-gnu` build without
`-Dcpu=cortex_a78c` is ~6–8x slower on CPU graph stages and must not be used
for H5 attribution. The measured artifact was built with:

```sh
~/.zig/latest/zig build bench-omni \
  -Dtarget=aarch64-linux-gnu -Dcpu=cortex_a78c -Doptimize=ReleaseFast -- --help
tools/ai/build_hexagon_hmx_probe.sh /tmp/h5-prof-build/lib
```

The cross-target `bench-omni` run step fails on the x86 host only after the
ARM64 binary is emitted under `.zig-cache/o/<hash>/omni-bench`; that emitted
binary and the cDSP library were copied to the Ventuno trusted directory
`/tmp/h5-prof-20261225/`.

```sh
cd /tmp/h5-prof-20261225
env -u HOME_LFM3_MMPROJ -u HOME_LFM3_TOKENIZER \
  HOME_LFM3_BACKBONE=/tmp/lfm3-q8/LFM3-Omni-2B-Q8_0.gguf \
  DSP_LIBRARY_PATH=/tmp/h5-prof-20261225 \
  taskset -c 0-3 ./omni-bench-a78c \
    --hmx-q8 --threads 4 --no-placement --warmup 1 --iterations 2 \
    --long-prefill 256 --long-decode 128 \
    --profile-out /tmp/h5-prof-20261225/profile-q8-256-a78c.json \
    --json > result-q8-256-a78c.json 2> run-q8-256-a78c.err

# CPU comparator (no --hmx-q8, no DSP_LIBRARY_PATH):
env -u HOME_LFM3_MMPROJ -u HOME_LFM3_TOKENIZER -u DSP_LIBRARY_PATH \
  HOME_LFM3_BACKBONE=/tmp/lfm3-q8/LFM3-Omni-2B-Q8_0.gguf \
  taskset -c 0-3 ./omni-bench-a78c \
    --threads 4 --no-placement --warmup 1 --iterations 1 --decode-tokens 1 \
    --long-prefill 256 --long-decode 0 \
    --profile-out /tmp/h5-prof-20261225/profile-cpu-256.json \
    --json > result-cpu-256.json 2> run-cpu-256.err
```

After copying the profiles locally, run from the repository root:

```sh
run=/tmp/h5-prof-20261225-local
python3 -B tools/ai/h5_profile_analyze.py "$run/profile-q8-256-a78c.json" \
  --tokens 256 --json-out "$run/analysis-q8-256-a78c.json"
python3 -B tools/ai/h5_profile_analyze.py "$run/profile-cpu-256.json" \
  --tokens 256 --json-out "$run/analysis-cpu-256.json"
```

Pinned model digest (matches `config/ai/g0-manifest.json`):
`59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4`
(`LFM3-Omni-2B-Q8_0.gguf`, 1,846,240,768 bytes).

Historical r1 artifacts are preserved under `/tmp/h5-prof-20261225-local/` and
`/tmp/h5-prof-20261225/`; the corrected r2 artifacts/hashes are listed above.
The historical analysis JSON preceded strict aggregation cleanup; use the r2
strict analyses for aggregate power values. Historical r1 hashes:

| Artifact | SHA-256 |
|---|---|
| `omni-bench-a78c` (A78C build) | `cb4db1b469d02db86de78d0909e609a13b6530ae498aee1cdf6446494343bd6a` |
| `libhome_hmx_probe.so` (method 14) | `84bf943302e2021c58e52ad535f6e4da8a9b45b6620fa7905c162644600ce90a` |
| `profile-q8-256-a78c.json` | `b19b98b2102352122a03f04baf6d35e932f5c74af8b71e1bd75ca9b37a191581` |
| `result-q8-256-a78c.json` | `07346f98a0bea970ac8acc8091d6b100f3bebdf2dea8fc1a76b2ee818de2c8b9` |
| `profile-cpu-256.json` | `76174cc951a530300ae527761511810854af3d022ae8cf15d866a8941045e8cd` |
| `result-cpu-256.json` | `3d571c653e9db284b748d0ec524c5df78e18c6be29b2f6196057f13bf788a5f3` |

## H5.1 results — HMX Q8_0, 256-token prefill

The profiled A78C run median was **1,690.718 ms = 151.4 tok/s**, +2.421%
versus the H4 reference (1,650.76 ms = 155.08 tok/s). The exported iteration
was **1,718.847 ms = 148.9 tok/s**, +1.664% versus that profiled median and
+4.125% versus H4. Both the median and capture include method-14 overhead;
neither comparison isolates it. The CPU-only comparator median was
3,691.263 ms = 69.35 tok/s.

### Wall-time attribution (HMX capture, 1,718.847 ms captured)

| Bucket | ms | % total | Notes |
|---|---:|---:|---|
| HMX projection calls (153) | 1,038.545 | 60.42% | Host + RPC + DSP |
| CPU attention core | 281.588 | 16.38% | RoPE / cache append / attention / gate |
| CPU SwiGLU | 215.957 | 12.56% | FFN activation |
| CPU short-conv state + GLU | 102.298 | 5.95% | 13 short-conv layers |
| CPU LayerNorm | 55.379 | 3.22% | ln1 / ln2 / q/k norm / sandwich norms |
| CPU head projection (128000x2048x1) | 11.865 | 0.69% | Only final token logits |
| CPU add | 12.117 | 0.70% | Residual adds |
| CPU schedule / embedding / batch-bind / output-norm / other | 0.819 | 0.05% | 443,127 + 277,449 + 92,493 + 4,635 + 1,198 ns |
| **Covered** | **1,718.569** | **99.9838%** | unaccounted 0.278 ms |

### HMX projection breakdown (1,038.545 ms)

| Component | ms | Share of HMX wall | Definition |
|---|---:|---:|---|
| Host↔rpcmem weight copy | 121.790 | 11.73% | `@memcpy` packed W every call |
| Host↔rpcmem input copy | 39.210 | 3.78% | X f32 copy |
| Blocking FastRPC wait (`submit(.invoke)`) | 781.912 | 75.29% | driver + worker + DSP |
| Host output copy | 49.778 | 4.79% | Y copy out of rpcmem |
| Host finite validation | 45.477 | 4.38% | `checkFinite` after RPC |
| Other host/accounting | 0.378 | 0.04% | Checks |
| — of RPC wait: DSP `locked_total` | 365.921 | 35.23% | Inside `home_hmx_prefill_locked` |
| — of RPC wait: outside locked kernel | 415.991 | 40.05% | Residual including driver/cache/worker and DSP setup/query time |

DSP-side stage totals over the 153 calls:

| DSP metric | Value | Notes |
|---|---:|---|
| `locked_total_us` | 365.921 ms | Per-call sum inside locked kernel |
| `hmx_active_us` | **20.904 ms** | Software issue-to-drain wall, including waits (5.7% of locked) |
| `hmx_idle_us` | **345.017 ms** | Locked wall minus issue-to-drain (94.3% of locked) |
| `hmx_issue_us` | 14.884 ms | Instruction issue loop |
| `hmx_sync_us` | 6.835 ms | `hmx_syncht` waits, including staging barriers; 36,310 sync calls |
| `x_pack_us` | 50.353 ms | 612 X-pack calls |
| `w_stage_us` | 80.392 ms | 18,155 W-slab stage calls |
| `epilogue_us` | **199.204 ms** | 72,620 epilogue calls (54.4% of locked) |
| `hmx_kernel_calls` | 91,052 | Board issue batches/tiles |
| `tiles` (padded 32^3) | 11,458,048 | `slabs * ceil(n/32) * ceil(k/32)` |
| `slabs` / `panels` | 18,155 / 153 | One panel per projection (N=256 fits) |

The issue-to-drain interval spans **1.216% of total prefill wall** and
**2.013% of HMX projection wall**. Neither it nor the remaining locked
wall measures hardware busy/idle time or utilization. Issue and sync timers
overlap the issue-to-drain interval; sync also includes staging barriers
outside it. Their sum (14.884 + 6.835 = 21.719 ms) exceeds the 20.904 ms
proxy by 0.815 ms. These nested measurements include timer sampling overhead
and 1 µs quantization; they are not additive wall-time buckets.

### Actual M,N,K matrix inventory (all 154 projections)

| M | K | N | Path | Count | Wall ms |
|---:|---:|---:|---|---:|---:|
| 7680 | 2048 | 256 | HMX | 48 | 431.297 |
| 2048 | 7680 | 256 | HMX | 24 | 222.181 |
| 2048 | 2048 | 256 | HMX | 35 | 174.307 |
| 6144 | 2048 | 256 | HMX | 13 | 103.203 |
| 512 | 2048 | 256 | HMX | 22 | 74.743 |
| 16 | 2048 | 256 | HMX | 11 | 32.814 |
| 128000 | 2048 | 1 | CPU | 1 | 11.865 |

- **HMX matrix executions:** 153. **HVX matrix dispatches:** 0 in this run
  (`--q8-npu` was not enabled). **CPU matrix executions:** 1 (the tied
  vocabulary head). DSP method-6 internally uses HVX helper passes for X
  packing/W staging/epilogue; those are counted separately above, not as
  dispatchable HVX matrix operators.
- **Logits check:** PASS. Only the final `128000x2048x1` head computes
  vocabulary rows; every body projection runs at `N=256`, and no intermediate
  projection computes full-vocab logits.
- **MACs:** 375,627,186,176 MACs (375.6 GMAC) total; 375,365,042,176 HMX.
  Effective total rate = 218.5 GMAC/s. The software proxy cannot establish
  hardware-only throughput.
  Reaching 3,600 tok/s at 256 tokens (71.1 ms) requires ~5.28 TMAC/s sustained
  effective throughput.

### FastRPC, copies, DMA and DDR round trips

| Movement / operation | Count | Bytes | Time |
|---|---:|---:|---:|
| FastRPC `invoke` calls | 153 | — | — |
| FastRPC `prepare` calls during capture | 0 | — | 0 ms |
| Host W copy (prepacked weights → rpcmem) | 153 | 1,472,457,472 | 121.790 ms |
| Host X copy (activation → rpcmem) | 153 | 459,276,288 | 39.210 ms |
| Host Y copy (rpcmem → activation) | 153 | 594,722,816 | 49.778 ms |
| **Host rpcmem copy total** | **459** | **2,526,456,576** | **210.778 ms** |
| Explicit method-6 DMA1 (`dma_calls`, `dma_bytes`) | **0 by construction** | **0** | — |
| FastRPC driver/cache DMA | unavailable | unavailable | not isolated |
| DSP DDR→VTCM W staging | 18,155 slab calls | 1,472,457,472 | 80.392 ms |
| DSP DDR→VTCM X pack | 612 calls | 459,276,288 read; 115,049,472 VTCM | 50.353 ms |
| DSP Y epilogue, live DDR stores | 72,620 calls | 594,722,816 | 199.204 ms |
| DSP logical DDR payload (X+W+Y) | — | 2,526,456,576 | — |

**H5.1 requirement 4:** the capture counts FastRPC invokes, host rpcmem
copies and logical DSP DDR/VTCM transfers. Explicit DMA1 is zero by
construction: the method-6 kernel issues no A2 DMA1 descriptors. FastRPC
driver/cache DMA operations and bytes are unobservable here
(`hmx.driver_dma: null`), not zero. Neither host copies nor logical payloads
measure physical DRAM or DMA traffic. The 415.991 ms residual is RPC wait
minus locked wall, not a measurement of DMA or transport alone.

The original `y_vtcm_bytes` counted one live-Y readout even when W8 used
multiple K groups. It undercounted accumulator reads for the 24 projections
with K=7680. The table reports live Y DDR stores only; do not use that
historical VTCM counter as a complete readout total.

**Repeated weight conversion:** one `hmx_prepack` conversion was recorded:
`1,472,457,472` bytes in `1,501,156,685` ns (~1.501 s), `repeated=false`.
That conversion is outside the prefill stage timer. The identical 1.472 GB
is copied host→rpcmem on each prefill (121.790 ms in this capture) and
read DDR→VTCM again by the DSP (80.392 ms). That is repeated **transfer**,
not evidence of another conversion. The original record alone cannot
exclude conversions outside the profiled text model.

### Effective DSP power/frequency settings

Four `HAP_power_get` queries per RPC × 153 RPCs = **612 queries** in the
exported iteration. All 153 replies reported aggregate `power_get_rc=0`:

| Field | Value |
|---|---|
| Effective DSP core clock (`clk_freq_hz`) | **1,497,600,000 Hz** (1.4976 GHz) |
| DCVS enabled | **0** (disabled) |
| `max_mips` | 1497 |
| `max_bus_bw` raw | 2,147,483,647 (`0x7fffffff`; raw HAP value) |
| `hmx_v2_rc` / `hmx_v1_rc` / `dcvs_rc` | 0 / -1 (unused) / 0 |
| Requested HMX corner / perf mode / freq | `0xffff` (max) / 0 (`HAP_CLK_PERF_HIGH`) / 0 (corner-driven) |

HAP reports clock/DCVS state and requested settings, not board wattage; no
power-draw claim is made.

### CPU-only comparator (same Q8_0, 256-token prefill)

Captured total 3,691.263 ms = 69.35 tok/s; coverage 99.8337%. CPU matrix
projections execute as 2,449 calls (`16`-token tiles + one head), totaling
3,044.133 ms (82.47%): 7680x2048x16 x768 (1,426.852 ms), 2048x7680x16 x384
(808.473 ms), 2048x2048x16 x560 (395.200 ms), 6144x2048x16 x208 (339.546 ms),
512x2048x16 x352 (58.232 ms), 16x2048x16 x176 (4.459 ms), head x1 (11.371 ms).
Non-projection CPU stages: attention_core 294.987 ms (7.99%), SwiGLU 208.340
ms (5.64%), batch_bind 63.244 ms (1.71%), LayerNorm 38.648 ms (1.05%),
short_conv 25.901 ms (0.70%), add 8.962 ms (0.24%). The head is still exactly
one final logits projection. CPU-only validation: `zig build test-engine`
passed (194/219 tests, 25 hardware-gated skips); H5 instrumentation builds
with the same engine tests.

## H5.2 optimization targets (derived from this profile)

1. **Eliminate transport/weight-transfer overhead.** HMX projection wall is
   1,038.5 ms, including 20.9 ms of software issue-to-drain wall. Biggest buckets:
   `rpc_wait` 781.9 ms (416.0 ms outside the locked kernel), host copies 210.8 ms (1.472 GB
   weight copy), finite validation 45.5 ms. Candidate changes: persistent
   mmap/rpcmem weight residency or pre-mapped packed-weight buffers, avoiding
   the 1.472 GB weight copy per prefill; reduce FastRPC cache-maintenance/driver
   overhead and RPC count (fused/multi-projection RPC); move finite checking
   into DSP or vectorize it; investigate why RPC time outside the locked kernel is ~2.7 ms per
   call.
2. **Cut DSP staging/epilogue overhead.** W stage 80.4 ms + X pack 50.4 ms +
   epilogue 199.2 ms dominate locked wall time. Candidate changes:
   optimize `finish_w8` HVX epilogue, overlap weight staging/HMX execution
   with double-buffered VTCM (8 MiB), reduce 36,310 syncs / 72,620 epilogue
   calls, and refine panel/batch scheduling.
3. **Reduce CPU non-projection work (668 ms, 38.9%).** Attention core 281.6
   ms, SwiGLU 216.0 ms, short-conv 102.3 ms, LayerNorm 55.4 ms. Candidate:
   SIMD/threadpool optimization of these ops, fuse norm/add/SwiGLU, optimize
   short-conv state, and evaluate integrating approved C2/C3 attention probes
   or offloading selected ops to HVX/HMX only after correctness gates.
4. **Reduce intermediate DDR round trips.** Every HMX projection currently
   leaves the DSP, is copied to host memory, may pass through CPU ops, and is
   copied back to rpcmem by the next projection. A fused graph schedule that
   keeps intermediate activations in rpcmem/VTCM and batches projections is
   one candidate for reducing the 153 RPCs and 2.526 GB of logical DDR
   traffic per 256-token prefill. Its effect on the 71.1 ms target is unmeasured.
5. **Preserve H4 separation.** These changes are engineering experiments;
   H4.TEXT/H4.VOICE acceptance remains blocked on locked held-out assets and
   quality evaluation. Any future acceleration change must be gated against
   quality and reset/retry semantics before promotion.

## Limitations and evidence labels

- Static/dynamic profile evidence is Ventuno-only; no hardware power meter or
  wattage measurement exists. HAP_power_get reports clock/DCVS/requested
  settings.
- FastRPC driver internals (cache maintenance, DMA engine activity, worker
  wake) are not directly observable; `rpc_outside_dsp_ns = rpc_wait_ns −
  1000 × locked_total_us` includes every part of the wait outside the locked
  kernel. Schema 1 reports only wall time for separate HVX dispatches, not
  their RPC traffic. This capture has none.
- Method 14 adds DSP timer reads, 36,310 sync counter updates and 612 HAP
  queries in this capture. Timing resolution is `HAP_perf_get_time_us` (1 µs).
  Isolating profiling overhead requires a paired method-6 versus method-14
  measurement on the same input and build (H5.2A).
- Single board, one Q8_0 model, one captured 256-token prefill iteration after
  warmup per run; r2 showed run-to-run variance versus r1. H5.2A paired
  method-6/method-14 and timer-calibration runs are required before attributing
  instrumentation cost. No held-out quality, speech, or H4 acceptance claim.
- `short_conv` showed run-to-run variance between captures; the analyzer gate
  and attribution coverage remain valid, and optimization comparisons must
  repeat runs with fixed CPU placement (`taskset -c 0-3`) and A78C build flags.
- Profile artifacts are diagnostic, not committed model weights or production
  configuration. H5.1 does not change production defaults.

## H5.2 gate progress

Status as of 2026-12-25. All approved gates below have independent dual review
(DeepSeek-1214 and Kimi-K3.1); `H4.TEXT`/`H4.VOICE` remain open and no route is
promoted.

| Gate | Status | Approved revision | Key evidence |
|---|---|---|---|
| H5.2A0 | RED/GREEN PASS | `53831fc953e8` | Portable H5.1 evidence gate/arithmetic; dual review |
| H5.2A | RED/GREEN PASS | `b9b3f951ed45` | Ventuno paired m6/m14/cpu capture; timer calibration (30.056 ns/read, 2.672 ns/empty loop); transport controls; calibration/evidence gate PASS; `17.96 TMAC/s` remains unverified |
| H5.2C0 | RED/GREEN PASS | `61d93db644a5` | Portable plan/ABI/compiler/scheduler; 27 named tests + root, 28/28 Debug & ReleaseSafe; static 153-op LFM3 plan |
| H5.2B | RED/GREEN PASS | `03667346b2a6` | Method-16 persistent rpcmem/FastRPC mapping route; Ventuno 1-tensor and 153-tensor inventory captures (`measured_schema PASS`); zero application packed-W copies/stub weight bytes on warm path; 612 readbacks; 128 MiB capacity denial `InsufficientCapacity`; ownership rollback/quarantine controls |
| H5.2C | RED/GREEN PASS | `638b3a7e7b24` | Method-17 session-resident W1/W3 executor; shared-input pair parity vs method 6; Ventuno capture: 10,000 board-traffic submissions + 100 cancellations across 100 sessions, 0 hangs/duplicates/leaks/guard failures; `measured_schema PASS`; verifier pipeliner miscompile fixed with full allowlist/SHA-256 retained |
| H5.2D | RED/GREEN contract PASS (portable; hardware BLOCKED) | `12dbc5514f` / `4b6b6a636b` | 177 synthetic FP32 epilogue cases, sticky first-failure and disjoint evidence validator; no device HVX/sticky acceleration or FP16 cycle claimed |
| H5.2E | RED/GREEN contract PASS (portable; hardware BLOCKED) | `cf2b58b136` / `4a586be387` | 188 plan/scheduler/evidence cases plus 6 delayed-consumer corruption witnesses; synchronous route retained, no overlap claim |
| H5.2F | RED/GREEN contract PASS (portable; hardware BLOCKED) | `aa731fd637` / `857cb6997d` | 135 FFN boundary/evidence cases plus independent oracle; no fused FFN device route or 24-set board capture claimed |
| H5.2G | RED/GREEN contract PASS (portable; hardware BLOCKED) | `b878ecff54` / `2143b506bb` | 135 attention/cache/evidence cases plus dense FP64 oracle; no DSP attention route or KV capture claimed |
| H5.2H | RED/GREEN contract PASS (portable; hardware BLOCKED) | `2f42642246`+`c5ad270613` / `45f154aafa` | 154 ShortConv/residual cases plus oracle; no DSP ShortConv route or state capture claimed |
| H5.2I | RED/GREEN contract PASS (portable; hardware BLOCKED) | `38f3abddce` / `5cac894f0a` | 187 backbone/decode cases plus witnesses; no one-submission graph route or device capture claimed |
| H5.2J | RED/GREEN contract PASS (portable; hardware BLOCKED) | `b319f5ae93` / `352238b2e1` | 226 confirmation/statistics/disposition cases; no benchmark promotion or H4 closure |

Remaining H5.2 production work (`D` device HVX/sticky epilogue and FP16 cycle,
`E` real DMA overlap, `F` fused FFN route, `G` DSP attention, `H` ShortConv
route, `I` one-submission backbone, `J` board confirmations/ablations) is not
implemented; only the frozen portable RED/GREEN contracts and validators are
complete. See `docs/h5.2-final-ledger.md` for the final handoff and rollback
baseline. No route is promoted and H5.2 evidence packets are not production
defaults.

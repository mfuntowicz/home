# HMX feasibility probe for LFM3 Q8

> **Archived probe.** These measurements describe the retired Hexagon Q8 and HMX paths. The build commands and parity targets no longer apply. See [LFM3-Omni on Hexagon](hexagon.md) for the current design.

This standalone FastRPC probe exercises three separate layers:

1. FastRPC capability queries.
2. Qualcomm DSP HAP/CRM power, VTCM and HMX acquisition.
3. An actual 32x32x32 FP16 HMX tile with scalar validation.

It uses no QNN, QAIRT, QAIC, engine code, SDK headers or CPU fallback. The
probe's minimal HAP declarations are in `dsp/hexagon/hmx/hap_runtime.h`; they
cover only the public API surface used here and are not vendor headers.

## What is verified

- **Compiler:** the supplied `$HOME/.local/llvm-hexagon/bin/clang` is LLVM
  `24.0.0git` (`443d69222de8`). The v75 build emitted `mxclracc`,
  `activation.hf = mxmem`, `weight.hf = mxmem`, `bias = mxmem2`,
  `cvt.hf = acc` and `mxmem(...) = cvt` in the tile path. The header also
  exposes `Q6_activation_hf_mxmem_RR`, `Q6_weight_hf_mxmem_RR`,
  `Q6_cvt_hf_acc_R` and `Q6_mxmem_cvt_RR`.
- **Ventuno capability queries:** FastRPC reports zero HMX depth and spatial
  support on the tested cDSP image (table below). These attributes do not
  gate the HAP/CRM resource path: `llama.cpp` hardcodes `n_hmx = 1` and asks
  HAP for HMX/VTCM directly. A zero capability report is therefore not proof
  that HMX is unusable.
- **Ventuno HAP path:** the unsigned cDSP accepted the following sequence on
  one power context:
  - `HAP_power_set` app type `HAP_POWER_COMPUTE_CLIENT_CLASS`;
  - DCVS v3 with core/bus corners at maximum and sleep disabled;
  - `HAP_power_set_HVX` power-up;
  - `HAP_power_set_HMX` (type 13) power-up;
  - CRM `compute_resource_attr_init`, serialize-off, VTCM `8 MiB` (minimum
    page `1 MiB`, minimum VTCM `0`), HMX requested;
  - `compute_resource_acquire`, VTCM pointer retrieval, `hmx_lock`,
    instruction issue, `hmx_unlock`, release.
  All recorded power, acquire, VTCM, lock, unlock and release codes were `0`.
- **Numeric HMX tile:** `hap-gemm` packs deterministic FP16 integers into
  32x32 activation and weight tiles (2048 bytes each), an identity
  scale/bias block, and packed 2048-byte output tile in VTCM. It executes
  HMX under the CRM lock and compares all 1024 output elements with a scalar
  oracle. Repeated Ventuno runs returned `mismatches=0` and sample
  `0x4400` (FP16 `4.0`).
- **Legacy provider path:** methods `int`/`hf` and `hvx-*` still exercise
  the separately linked explicit provider path; without
  `HMX_CONTEXT_OBJ` they correctly report no context provider.

## Capability queries

The host first selects unsigned cDSP (domain 3) with
`remote_session_control(DSPRPC_CONTROL_UNSIGNED_MODULE=2, ...)`, then calls
`remote_handle_control(DSPRPC_GET_DSP_INFO=2, ...)` for each attribute below.
The [FastRPC header](https://github.com/qualcomm/fastrpc/blob/cee3789f0dad7238908acf3c6fded7d17a71ba6a/inc/remote.h#L282-L319)
defines the three `uint32_t` fields (domain, attribute ID, capability) and
the zero-based `remote_dsp_attributes` enum; see also the
[handle](https://github.com/qualcomm/fastrpc/blob/cee3789f0dad7238908acf3c6fded7d17a71ba6a/inc/remote.h#L375-L379)
and
[session](https://github.com/qualcomm/fastrpc/blob/cee3789f0dad7238908acf3c6fded7d17a71ba6a/inc/remote.h#L621-L625)
request IDs.

On Ventuno, `caps` exited 0. All seven queries returned `rc=0`, including
both zero-valued HMX attributes.

| ID | Name | Meaning | Ventuno raw value |
|---:|---|---|---:|
| 1 | `UNSIGNED_PD_SUPPORT` | 1 supported, 0 unsupported | 1 |
| 3 | `HVX_SUPPORT_128B` | Number of 128-byte HVX units | 4 |
| 4 | `VTCM_PAGE` | Maximum VTCM page allocation size | 8388608 |
| 5 | `VTCM_COUNT` | Number of page-sized blocks available | 1 |
| 6 | `ARCH_VER` | Runtime architecture version, raw encoding | 36213 |
| 7 | `HMX_SUPPORT_DEPTH` | HMX depth support | 0 |
| 8 | `HMX_SUPPORT_SPATIAL` | HMX spatial support | 0 |

A nonzero query `rc` gives `value=unknown`, not zero. Do not infer bytes from
unspecified page units, convert HMX values into a context count, or compare
the raw architecture encoding directly to `compiled_arch`. A positive report
neither reserves memory nor grants permission. Only a successful unsigned-PD
query with value 1 permits opening the service.

## Ventuno results

Legacy explicit-provider path (no provider linked):

| Request | DSP status | Exit | Observation |
|---|---|---:|---|
| `int`, `hf` | `unavailable-no-context-provider(1)` | 3 | `compiled_arch=75`; neither clear instruction ran. |
| `hvx-int` | `hvx-locked-no-hmx-context-provider(7)` | 3 | HVX lock/unlock succeeded; no HMX provider. |
| `hvx-hf` | `hvx-locked-no-hmx-context-provider(7)` | 3 | HVX lock/unlock succeeded; no HMX provider. |

HAP/CRM path (default build):

| Request | DSP status | Exit | Observation |
|---|---|---:|---|
| `hap-int` | `issued-no-readback(0)` | 0 | HAP power/acquire/lock/unlock/release all `0`. |
| `hap-hf` | `issued-no-readback(0)` | 0 | HAP power/acquire/lock/unlock/release all `0`. |
| `hap-gemm` | `tile-matched(0)` | 0 | 32x32x32 FP16 HMX tile, `mismatches=0`, sample `0x4400` (`4.0`), all release codes `0`. |

These single-run host invocation times include FastRPC and RPC overhead and
are **not** HMX benchmarks.

### Ventuno HAP details

The working path calls `HAP_power_set` with one aligned request context
shared across app-type, DCVS, HVX and HMX votes. `HAP_power_set_HMX` (type
13) is sufficient on this v75 image; `HAP_power_set_HMX_v2` (type 14)
remains a fallback only if type 13 returns nonzero.

After the HAP client is created, every exit path votes HMX/HVX down and calls
`HAP_power_destroy_client` when available. `compute_resource_attr_set_cache_mode(&attr, 1)` returned `0` but caused
every subsequent `compute_resource_hmx_lock`, `compute_resource_hmx_lock2`
(shared) and `crm_hmx_lock3` attempt to return `1` on this Ventuno v75
image. The probe omits cache mode; with that change the first
`compute_resource_hmx_lock` succeeds. The `lock2`/`lock3` fallbacks remain
in the code for diagnostics and fail closed.

## Reproducing the Ventuno checks

Build from the repository root with no provider. Rebuild and deploy **both**
artifacts.

```sh
unset HMX_CONTEXT_OBJ
out="$PWD/zig-out/hmx"
tools/ai/build_hexagon_hmx_probe.sh "$out"
"$HOME/.local/llvm-hexagon/bin/llvm-objdump" -d --mcpu=hexagonv75 --mattr=+hmx "$out/libhome_hmx_probe.so"
readelf -Ws "$out/libhome_hmx_probe.so"
"$HOME/.zig/latest/zig" build-exe tools/ai/hmx_probe.zig -lc -dynamic -O ReleaseFast -femit-bin="$out/hmx_probe"
```

For an off-board build targeting AArch64 GNU/Linux add
`-target aarch64-linux-gnu` to `zig build-exe`. Inspect the ELF before
loading: expect the private clear opcodes, the paired `mxmem`/`cvt` tile
instructions, the exported `home_hmx_probe_handle_invoke`, and weak undefined
HAP/CRM imports plus the QuRT HVX lock pair. The host needs dynamic libc,
`libcdsprpc.so.1`, cDSP access and unsigned PD support.

On Ventuno set `out` to the trusted absolute directory containing the copies.
Run each line separately and stop on transport, release or timeout failures
rather than retrying.

```sh
timeout -k 2s 10s "$out/hmx_probe" caps
export DSP_LIBRARY_PATH="$out"
timeout -k 2s 10s "$out/hmx_probe" hap-int
timeout -k 2s 10s "$out/hmx_probe" hap-hf
timeout -k 2s 10s "$out/hmx_probe" hap-gemm
```

`caps` (also the no-argument default) queries only, without opening a
service. `hap-int`/`hap-hf` request one accumulator clear; `hap-gemm` runs
the validated 32x32x32 FP16 tile described above. The legacy `int`, `hf`,
`hvx-int` and `hvx-hf` modes remain available.

Exit 0 means a complete `caps` query or successful HAP/tile operation;
1 covers query failure, transport, protocol, mismatch or release errors;
2 is usage; 3 is unsupported unsigned PD, unsupported runtime stage or denied
acquisition. Each process makes at most one synchronous service invocation.
An eight-second host alarm exits 124 without retrying or reusing in-flight
buffers; the outer timeout is a second guard. Neither guarantees cancellation
on the DSP. `elapsed_ns` measures host blocking invoke time including FastRPC
overhead, not HMX cycles.

The script honors `CLANG` and `ZIG`. It uses
`--target=hexagon -mcpu=hexagonv75 -mhvx=v75 -mhvx-length=128b -mhmx -std=c11
-ffreestanding -O3 -fPIC -G0 -fno-fast-math -ffp-contract=off -fno-vectorize
-fno-slp-vectorize -fvisibility=hidden`. Disabling vectorization keeps
validation scalar outside the lock. `zig ld.lld -shared -Bsymbolic
--hash-style=sysv -z max-page-size=4096 -z norelro --no-rosegment
-z separate-loadable-segments` links `libhome_hmx_probe.so` without CRT or
SDK libraries.

## RPC and HAP contract

Open/close use FastRPC scalars `0x00020001`/`0x01000010`. Method 2
(`0x02010100`) keeps its 16-byte request and 20-byte reply. Method 3
(`0x03010100`) appends a signed `hvx_rc` (24 bytes total). Method 4
(`0x04010100`) is the HAP path and returns stage return codes, context id,
VTCM size, mismatch count and sample bits. Native `remote_arg` is 16 bytes on
LP64 and 8 on DSP. The little-endian v1 request is version, sequence, layout
(1 integer, 2 FP16, 3 FP16 tile), binary32 fill; only finite zero fill is
supported. Invalid handles, method, sizes, alignment, overlap or ABI version
fail the RPC; bad layout and nonfinite fill have separate statuses. No host
input can supply a HAP context, VTCM pointer or HMX grant.

The [Qualcomm HMX lock contract](https://docs.qualcomm.com/doc/80-77512-1/topic/group__HMX.html)
requires a resource-manager grant and a **same-thread HMX lock before
executing HMX instructions**. The HAP path acquires VTCM+HMX, obtains the
VTCM pointer internally, locks HMX, issues the tile, unlocks and releases.
`qurt_hvx_lock(1)` is not an HMX grant.

`HMX_CONTEXT_OBJ=/absolute/path/to/adapter.o` links the legacy trusted
Hexagon PIC provider for the `HOME_HMX_CONTEXT` path. That path is kept for
comparison; the HAP path is the verified Ventuno route.

## Tile layout and next steps

For the validated 32x32 FP16 tile, VTCM uses 2048-byte-aligned sections:
activation 2048 B, weight 2048 B, output 2048 B and a 256-byte scale/bias
block. Activation/output use the crouton index `((m >> 2) & 7) << 7 |
((m >> 1) & 1) << 6 | (c & 31) << 1 | (m & 1)`; weights use
`((k >> 1) & 15) << 6 | (n & 31) << 1 | (k & 1)`. The identity block has 32
FP16 scale entries of `1.0` (`0x3c00`) followed by 32 zero bias entries.

Next work:

1. Measure repeated HMX tile throughput and multi-tile 32x64/64x64 shapes,
   including VTCM staging and pool/thread reuse; the current probe is not a
   benchmark.
2. Decide the LFM3 Q8 path: FP16 dequantization versus signed/unsigned 8-bit
   HMX variants, including exact scale correction (`a + 128` and
   `128 * sum(w)`), saturation and tails.
3. Integrate a persistent HAP context and clean power-off/teardown into the
   engine only after the resource lifecycle is bounded and contention-tested.
4. Keep QNN/QAIRT/QAIC out of the path; the HAP runtime symbols are weak and
   missing stages fail closed.

## Implemented HMX GEMM benchmark path

- Added method 5 (`0x05040200`, 24-byte request, 108-byte reply) in
  `dsp/hexagon/hmx/hmx_gemm.{c,h}`, registered through `hmx_probe.c`.
  It performs one HAP/CRM grant and same-thread HMX lock per RPC, bounds
  VTCM panels, pads tails, validates against host scalar oracles, and cleans
  up power/CRM state on every exit. It supports FP16, affine FP16
  (scale/bias), dequantized FP16, and an exact Q8_0 signed-dot reconstruction
  with ordered FP32 per-block scaling and unsigned-activation correction.
- Added host harnesses `tools/ai/hmx_gemm.zig` and
  `tools/ai/build_hexagon_hmx_gemm.sh`; `hmx_probe.zig` and its build script
  share the FastRPC loader/skeleton. Run `fp16`, `affine`, `dequant`, `q8`,
  `suite --json`, or `reject`.
- Ventuno results (`DSP_LIBRARY_PATH` set, HAP runtime):
  - FP16/affine/Q8 suites report **0 mismatches** for 32x32x32, 35x67x33
    tails, 64x64x128, 64x64x256, 256x512x512, 256x2048x{1,8,16,32}, and
    2048x2048x{1,8,16,32}. `reject` rejects 4/4 nonfinite/overflow cases.
  - Representative median blocking RPC times (including HAP/staging/validation):
    FP16 32x32x32 ~1.9 ms; FP16 256x512x512 ~17.1 ms (3.93 GMAC/s);
    FP16 2048x2048x16 ~39.0 ms (1.72 GMAC/s); Q8 2048x2048x16 ~363.5 ms
    (0.185 GMAC/s).
  - Current HMX is numerically verified but slower than the CPU/HVX paths:
    scalar VTCM staging, per-block Q8 readback, and low decode-column
    utilization dominate. It is not integrated into the production engine yet;
    faster paths require batched/pipelined VTCM staging and packed Q8 epilogues
    before re-benchmarking on the full LFM3 loop.
- Reviews: DeepSeek PASS and Kimi PASS on the final HMX implementation; host
  builds/disassembly confirm real HMX instructions and weak HAP/CRM runtime
  imports.

## Method 6 fast prefill and engine integration (2026-12-24)

### Why the earlier HMX path was slow

- The Qualcomm AI Hub 3,735.73 prefill / 30.79 decode tok/s result for
  LFM3-1.7B Q4_0 on Ventuno Q is the **NPU** row (GenieX v0.13.0 /
  llama.cpp), with 3,968 new prompt tokens, 1,024-token microbatches and the
  documented default grouped W8A8 HMX path (2,048-element K groups). Q4_0 is
  the stored file format, not proof of exact Q4_0 arithmetic. CPU llama.cpp
  measured on the same board (4 threads, Q4_0 model) was 96.20 tok/s at 384
  tokens and 85.01 tok/s at 3,968 tokens.
- Phase instrumentation of the old method 5 showed the matrix unit was not the
  bottleneck: DSP scalar oracle readback/validation dominated FP16 (79.7% at
  2,048²×512) and much of Q8; exact per-K32-block Q8 accumulation required a
  clear, two loads, two conversions and two stores per block, plus an HVX
  i24/scale epilogue (68.8 ms at 512 tokens); scalar VTCM staging, per-call
  HAP/CRM power setup (~1.2 ms) and outer RPC (~3–4 ms) dominated small N.
- Historical method-5 medians (2048²×16) improved in-tree from FP16 39.02 ms /
  Q8 363.46 ms to FP16 11.44 ms / Q8 11.46 ms prepacked; the old 363 ms result
  was the scalar epilogue, not the matrix unit.

### Method 6 (`HOME_HMX_PREFILL 0x06030200`)

- Added a no-oracle production-style path in `dsp/hexagon/hmx/hmx_gemm.{c,h}`
  and `hmx_probe.c` with modes `FP16_FAST`, `W8A8_Q4` and `W8A8_Q8`:
  - Input is f32 `[N,K]`, output f16 (FP16_FAST) or f32 (W8A8); host validates
    every output outside the timed RPC against an independent CPU emulator or
    dequantized reference. Method 5 remains the oracle/reject diagnostic.
  - FP16_FAST keeps one accumulation over all K, vectorized activation
    conversion/packing and dense output; ambiguous ±65504 tiles are replayed
    with a 0.5-scaled conversion to distinguish finite 65504 from saturated
    overflow (v75 USR saturation controls are read-only).
  - W8A8 packs weights once into per-M32 slabs: `kt*1024` signed W8 bytes in
    layout `(p>>2)*128 + lane*4 + (p&3)` plus per-group metadata
    `{f32 dw[32]; i32 sum_w[32]}` for G=2,048 K groups. Quantization follows
    the pinned ggml recipe: `D=max|d_b|`, multiplier ties up, Q4
    `u=16*(nibble-8)`, Q8 `u=code`, `dw=D*(8 or 128)/127`, alternating K4 code
    ties `(u*m+64-((p>>2)&1))>>7`, saturation to i8. Device accumulates one
    group with one clear, extracts all 32 accumulator bits through four CM
    byte planes and sums group contributions in ordered f32; activation
    scales use per-row/group reciprocal-multiply ties-to-even with zero-row
    and subnormal-dx rejection.
  - Persistent HAP/CRM/power session (first successful invoke retains through
    subsequent calls, released on handle close/failure/method change); `FRESH`
    flag exists for lifecycle comparison; all staging failures drain HVX VTCM
    stores before exit.
  - Shape limits: M,K ≤ 8,192; N ≤ 4,096 per invoke; multi-panel loop and
    bounded `:deep` transfers ≤32 tiles and within CRM pages.
- Ventuno measurements (fixed harness, persistent session; median RPC ms):
  - W8A8 Q4: 2048²×128 2.047 ms, 512 3.065 ms, 1024 4.757 ms; 7680×2048×1024
    14.276 ms; 6144×2048×1024 ~10.3 ms (~1.25 TMAC/s).
  - W8A8 Q8: 2048²×128 2.127 ms, 512 3.067 ms, 1024 4.719 ms; 7680×2048×1024
    14.462 ms.
  - FP16_FAST: 2048²×128 2.367 ms, 512 3.335 ms, 1024 4.511 ms;
    7680×2048×1024 18.826 ms.
  - DSP setup median 4 µs persistent vs 1,228 µs fresh (median paired RPC
    saving 2.88 ms across 51 rows). Projection-only body estimates (153
    products, excluding attention/norms/head): W8A8 Q4 ~551 tok/s at 512 and
    ~716 tok/s at 1,024; Q8 ~573/~708; FP16 ~521/~633.
- Correctness/validation: 225 harness result rows and 37,930,565 checked
  outputs with zero tolerance failures and zero W8 emulator bit mismatches;
  method-5 suite 104 rows and 12 rejects intact; fast reject 42 invalid cases
  plus 8 valid half conversions including ±65504/±65519/±65520/±131008 and a
  forced-saturation build; tails M/N/K, K=7,680 group tail, N=4,096 multi-panel
  and extreme scales covered.

### W8A8 accuracy policy

- Real-weight CPU study (`/tmp/hmx-accuracy`): per-projection relative L2 at
  G=2,048 was Q4 1.432% / Q8 1.448% (Gaussian), 3.21% heavy-tail, 6.05% at a
  32σ outlier; full 17-token causal forward logit drift was Q4 4.56% / Q8
  5.08% with ties-even (G=512: 2.88/2.69%), with one top-1 change in 17 under
  an upstream-style rounding proxy. The hybrid peak/RMS fallback reduced drift
  to ~1.2% but consumed 72–74% of projection MACs.
- Unconditional `(prod+64)>>7` is unacceptable (constant-row Q4 error 20.2%);
  use ties-even `(prod+63+((prod>>7)&1))>>7` or the documented alternating
  four-lane rule. Preserve signed f16 scales and subnormal handling. W8A8 is
  an **explicit opt-in approximate** mode; native/strict CPU paths and decode
  remain unchanged.

### Engine integration

- Added `src/engine/hexagon/hmx.zig` (worker-owned FastRPC handle, method 6,
  reusable rpcmem buffers, N>4096 chunks, recoverable-vs-fatal error
  classification, quarantine on timeout/transport/malformed reply, strict
  status-0 validation), `src/engine/hmx_prefill.zig` (GGUF Q4_0/Q8_0 →
  method-6 packer with tests), `Execution.hmx_backend`/`hmx_min_tokens=128`,
  `Batch` dispatch for `hmx_w8`, `Model.enableHmxW8` prepacking the 153 body
  matrices, and a 512-token `CausalBatch` scratch panel path in
  `lfm3_text.Session` (final-panel ≥128 split, alias/rollback/reset checks).
  `--hmx-q4` / `--hmx-q8` opt in in `omni_bench`; short prompts, decode, head
  and 1–7 s audio prompts (≤99 positions) stay CPU.
- Ventuno ReleaseFast, Q4_0, 4 threads, W0/I1, one-time prepack ~1.47–1.51 s
  excluded from stage timings:

| Prompt tokens | CPU prefill | HMX prefill | Speedup | Top token |
|---:|---:|---:|---:|---:|
| 384 | 5.356 s (71.7 tok/s) | 2.358 s (162.8 tok/s) | 2.27× | 22/22 |
| 512 | 7.465 s (68.6 tok/s) | 3.174 s (161.3 tok/s) | 2.35× | 22/22 |
| 1,024 | 16.913 s (60.5 tok/s) | 7.566 s (135.3 tok/s) | 2.24× | 22/22 |

- Versus matched 4-thread CPU llama.cpp (96.2 tok/s at 384, 85.0 tok/s at
  3,968), HMX engine prefill is 1.69× faster at 384 and ~1.4–1.6× at 1,024;
  it remains ~23× below the published 3,736 tok/s NPU/GenieX figure, which
  uses 1,024-token microbatches and a fused whole-graph W8A8 schedule. Current
  remaining costs are CPU attention/norms/ShortConv/head, per-projection host
  copies and RPCs, no DMA/HMX overlap or persistent weight residency, and
  512-token panels. W8A8 remains opt-in and approximate.

### Reviews and verification

- DeepSeek and Kimi reviews passed on both the method-6 kernel (after fixing
  FP16 saturation detection, VTCM drain on pack errors, emulator dx checks and
  suite/reject coverage) and the engine integration (after enforcing strict
  precision gating, preserving recoverable worker sessions, rejecting status
  18, timing combined-audio prepack and adding panel/worker tests).
- Host `zig build test-engine` and `zig build -Doptimize=ReleaseSafe`: green;
  host HMX prepack tests 13/13; Ventuno HMX harness suites/rejects green;
  targeted Ventuno engine HMX tests 3/3 and native CPU 2/2; 384/512/1,024-token
  Q4 benchmarks completed with finite outputs and matching top tokens.

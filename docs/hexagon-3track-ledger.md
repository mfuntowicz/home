# Ventuno Q three-track Hexagon gate ledger

> **Archived ledger.** The gate results describe the retired Hexagon kernels and probes. Their commands, parity targets and remaining work are historical, not current requirements. See [LFM3-Omni on Hexagon](hexagon.md).

Status as of 2026-12-25. This ledger records the completed, dual-reviewed gate
packets and the remaining work. Gate packets live outside the measured source
tree under `/tmp/ventuno-gates/`; every accepted GREEN has two distinct,
unqualified DeepSeek + Kimi PASS receipts bound to the packet manifest SHA-256.
No production defaults, model weights or deployment policy were changed by
this sprint.

## Completed gates

| Gate | Approved revision | Packet manifest prefix | Packet / receipts |
|---|---|---|---|
| H0 | `cf973c876e79` | `1bc751e14b3d` | `H0/H0.GREEN.r2` |
| H0.BOARD | `1e17c0e49b1d` | `5d209cda74e5` | `H0BOARD/H0BOARD.GREEN.r2` |
| A1 | `04cbec29aedd` | `a22b4a354aa3` | `A1/A1.GREEN.r1` |
| A2.VTCM | `dab342e27e5a` | `dbe51028cd99` | `A2VTCM/A2.VTCM.GREEN.r2` |
| A2.HVX | `22f5c23dcc32` | `079f00637486` | `A2HVX/A2.HVX.GREEN.r1` |
| A2.DMA | `389069a842e2` | `0d73e62c0688` | `A2DMA/A2.DMA.GREEN.r1` |
| B1 | `97df0607b9d4` | `3bd0dfea5eb7` | `B1/B1.GREEN.r2` |
| C1 | `720b01652046` | `9a89d249b111` | `C1/C1.GREEN.r1` |
| B2.HVX | `c9eb87577211` | `9d39fe899c25` | `B2/B2.HVX.GREEN.r1` |
| C2 | `7951bbf6e06c` | `ecbd33ee1ddd` | `C2/C2.GREEN.r1` |
| A3.INT | `ee3f26803936` | `3070ad5232bf` | `A3/A3.INT.GREEN.r1` |
| A3.FP16 | `e6213f1d798e` | `a4be28587bbf` | `A3/A3.FP16.GREEN.r1` |
| B2.INT | `577c38577016` | `e75dcd924960` | `B2/B2.INT.GREEN.r1` |
| B2.FP16 | `af9582931733` | `9b78babf5d79` | `B2/B2.FP16.GREEN.r1` |
| A4 | `56adfdf8e820` | `3df8d7efc9a6` | `A4/A4.GREEN.r2` |
| C3.HVX | `02c0be434ee6` | `c44d010d9314` | `C3/C3.HVX.GREEN.r1` |
| C3.FP16 | `2c61b75989ef` | `72f80208e611` | `C3/C3.FP16.GREEN.r1` |
| C3.INT | `97a9825b351c` | `f6ee1b999ce7` | `C3/C3.INT.GREEN.r2` |
| B3.INT.G2048.FWHT0 | `3068daf7b029` | `c4c7ab82806d` | `B3/B3.INT.G2048.FWHT0.GREEN.r1` |

Each row's receipts are `<packet>.receipts.json` alongside the packet (or
`<packet>/…receipts.json` for older packets); receipts contain the exact
reviewer invocation IDs, packet SHA-256, revision and empty blockers/changes.
The latest approved candidate revision in the table is `3068daf7b029` (B3);
the DNS repair commits after it are separate production work. Production
defaults remain CPU except for explicit opt-in HMX selection in `omni_bench`.

## Capability matrix

| Area | State | Evidence / limits |
|---|---|---|
| A1 fake transport | Verified, host deterministic | Bounded queue/session, wrap, stale generations, duplicate completion, timeout and cleanup; no hardware claim. |
| A2.VTCM | Verified on Ventuno V75 | HAP/CRM VTCM acquisition, alignment/guards, contention, release/reacquire and fault cleanup; 8 MiB grant observed. |
| A2.HVX | Verified on Ventuno V75 | Asymmetric HVX numerical reference and scalar tails; QuRT lock/unlock only for HVX. |
| A2.DMA | Verified on Ventuno V75 | Fenced guarded DMA1 round trips, cache visibility, minimum buffer, denial and recovery. |
| A3.INT | Verified on Ventuno V75 | Method-6 W8A8_Q8 integer HMX tile, exact goldens, guards, fresh/reused lifecycle; publishes `HMI1` (`0x31494d48`) at reply offset 76. |
| A3.FP16 | Verified on Ventuno V75 | Method-6 FP16_FAST tile, exact half references, guards, lifecycle; publishes `HMF1` (`0x31464d48`) at reply offset 76. |
| B1 | Verified, host portable | Q4_0 and grouped W8A8 oracles, GGUF/GGML edge cases, negative scales/ties/padding; no device claim. |
| B2.HVX | Verified on Ventuno V75 | Forced HVX128 method 9 (`0x09030200`) grouped Q8 projection at K=2048/7680, M=1..512, widths up to 7680, FFN down, denials, VTCM/DMA/cache guards; `HVX1` only after cleanup. |
| B2.INT | Verified on Ventuno V75 | Method-6 prepacked W8A8_Q4/Q8 projections with independent packed/byte/correction/isolated-partial oracles, guards/lifecycle and `HMI1` on both integer modes. |
| B2.FP16 | Verified on Ventuno V75 | Method-6 FP16_FAST comparator against pinned B2.HVX capture; HMF1, guards, denials, lifecycle; measured accuracy/timing. |
| C1 | Verified, host portable | Dense and tiled FP64 attention references, masks/GQA/ring/tails; hand-checked 128/128.5 sentinel cases. |
| C2 | Verified on Ventuno V75 | Method 10 (`0x0a050200`) synchronous HVX128 full/sliding attention, masks, GQA reuse, wrapped DMA spans, VTCM scratch plans, head-0 trace, `ATN1` after cleanup. |
| A4 | Verified on Ventuno V75 | Persistent sleeping resident worker, epoch tickets, guarded buffers and confirmed teardown; 6/6 board tests, 10,000 mixed submissions with zero wrong results/guard changes/stale acceptances/leaks; resident p95 2.390 ms, wake 6.014 ms, abort 0.688 ms, reader-loss 500.587 ms. Resident vs batch median gain −0.49% (95% CI −2.20%…+1.25%): **NO PROMOTION**. Deterministic skeleton `c774c776...`. Production defaults unchanged. |
| B3.INT.G2048.FWHT0 | Verified on Ventuno V75; **NO PROMOTION** | Approved B2.INT method-6 Q8 prepacked cache keyed on nine value fields; 7/7 board tests, 72 ReleaseSafe calls, exact `HMI1` and `Y_sha256=fc52062e...`; conversion W8 rel_l2 0.01022/cos 0.999948, Y rel_l2 0.030346 (> 0.02 bound)/cos 0.999540; paired prepare gain 79.97% (CI95 79.79–80.10%). `PackedCache` remains unwired; no dispatch/default change. |
| C3.HVX | Verified on Ventuno V75 | Method 11 (`0x0b050200`) PIP1 one-query two-bank pipeline with reader/generation fences, stop/release drain, cancellation and safe reuse; 4/4 board tests, 1,000 jittered calls bitwise trace `86ba80b9...`; C2/B2.HVX/VTCM/DMA regressions; wrong-path/stale-V controls detected. Probe-only; no integration claim. |
| C3.INT | Verified on Ventuno V75 | Method 12 (`0x0c050300`, HIA1) synchronous W8A8 HMX attention with separate Q/P row and K/V column scales, FP32 accumulation/output, masks/GQA/tails/guards/lifecycle; r2 cleans late nonfinite denials while preserving early K/V counts; fresh green skeleton `91d60c28...`; board C3.INT 5/5 + 40/40 regressions per mode, 60 cases + 1,000 bitwise replays, late-denial harness 10/10 clean, negative controls detected. Probe-only; no integration claim. |
| C3.FP16 | Verified on Ventuno V75 | Method 13 (`0x0d050200`, HFA1) synchronous FP16 HMX attention with FP32 accumulation/normalization, masks/GQA/tails/guards/lifecycle; board 50/50 regressions per mode, 60 replies + 1,000 bitwise repeats `6bd06668...`; max projected error 0.00000462, worst L2 0.000210, min cosine 0.999999979; skeleton `506f4d86...`; negative controls detected. Probe-only; no integration claim. |
| H4.TEXT / H4.VOICE | Partially exercised; GREEN blocked/pending | Verified pinned Omni model digests; voice-sim controlled-proposal replay 40/40 (`replay.py score`: pass, 0 unexpected dispatches, 0 false successes) and Omni kit unit tests 8/8. **Blockers:** no locked held-out text perplexity corpus/teacher-force corpus; no locked 500 French recordings or real audio fixtures; no upstream device route or automatic HMX fallback exists; C2/C3/B2/B3 remain probe-only in production; new HMX/C3 attention dispatch and H4 RED/GREEN packets are not implemented. The 40 development cases cannot establish speech accuracy. |
| DNS | Commit `28fe0ebbf5` | `dnsd` receiver moved to shared `home_io` io_uring with `SINGLE_ISSUER` + `DEFER_TASKRUN`, legacy ring-fd wait fallback, bounded shutdown drain, staged UDP `sendto` through `IoService`, and `home_io`/`dnsd_receiver` tests wired into `zig build test`. Round-2 dual review PASS (`DNS.RECEIVER.r2`); 20/20 io tests, 752/752 full tests, deployment and DNS gate checks green. |

## Measurements (measured on Ventuno unless stated)

- **B2.HVX captured projection** (ReleaseSafe, M=1 K=2048 N=6144, Q8, FWHT=0):
  x pack 9 µs, DMA 2,268 µs, compute 3,376 µs, rescale 31 µs; 2 MiB VTCM,
  12,632,064 B DMA/192 fences, 98,304 HVX vectors, 6,144 partials/checked,
  0 guard/lock/unlock/release errors. All 23 ordered calls and 5/5 tests passed;
  VTCM 5/5, DMA 3/3. Correctness/comparator only; no llama.cpp promotion claim.
- **B2.INT** (ReleaseSafe, captured Q8 M=1 K=2048 N=6144): host W packing
  22,285,952 ns; blocking RPC 3,915,698 ns; DSP setup/staging/locked
  1,543/562/684 µs. Each B2.INT board run: 122 calls, 32 HMI1 Q4 + 32 HMI1 Q8
  successes, 113,463 exact finite values per precision (72,972 isolated
  integer replay values), 24 clean denials, 34 envelope rejections.
- **B2.FP16** (ReleaseSafe, candidate skeleton `800cd7bb`): captured RPC
  fresh/acquire/reuse 4.989/4.278/2.520 ms; host W conversion 16.615 ms,
  packing 21.466 ms; reused DSP setup/staging/locked 5/1469/1674 µs. Captured
  native-f64 max abs 0.0003670941, relative L2 0.0003293532, cosine
  0.9999999459; rounded-half max abs 0.0001220703. 5/5 board tests, 48 calls,
  24 HMF1 successes, 53,283 finite outputs, 8 computation and 16 dispatcher
  denials.
- **C2** (ReleaseSafe, sliding seq 3): 589,824 K/V bytes per plane, 10 DMA
  fences per plane, 16,384 dots, planned 206,336 B; 4/4 tests, 33 calls
  (9 success, 18 invalid, 2 empty, 4 insufficient), recovery seq 33, method-8
  control; VTCM/DMA/B2.HVX regressions passed. No timing/promotion claim.
- **A4** (ReleaseSafe, Ventuno): 10,000 mixed resident submissions with zero
  wrong results, guard changes, stale acceptances or leaked slots; resident
  p95 2.390 ms (batch 2.206), wake 6.014 ms, idle host CPU 0.170 ms over
  101.602 ms, abort 0.688 ms, reader-loss deadline 500.587 ms. Resident vs
  batch median gain −0.49% (CI95 −2.20%…+1.25%): **NO PROMOTION**.
- **C3.HVX** (ReleaseSafe, Ventuno): 4/4 board tests, 1,000 jittered calls
  bitwise trace `86ba80b9...`, deterministic skeleton `9f8a2bd5...`; C2 4/4,
  B2.HVX 5/5, VTCM 5/5, DMA 3/3 regressions; wrong-path/stale-V controls
  detected. Probe-only.
- **C3.INT** (Debug/ReleaseSafe, Ventuno): 5/5 board tests + 40/40 regressions
  per mode; 60 corpus cases, seq=1060, `executed_HIA1_no_fallback=15`, 1,000
  bitwise replays with 64/64 delay bins; late-denial harness 10/10 clean per
  mode; fresh deterministic green skeleton `91d60c28...`; controls
  wrong-path `f4f2386a...` and wrong-axis `bb265f08...`. Probe-only.
- **C3.FP16** (Debug/ReleaseSafe, Ventuno): 6/6 C3.FP16 tests and 50/50
  regressions per mode; 60 replies, 1,000 bitwise repeats digest
  `6bd06668...`; max native error 0.0011587, max projected 0.00000462, worst
  relative L2 0.0002100, min cosine 0.999999979; skeleton `506f4d86...`;
  controls detected. Probe-only.
- **B3** (ReleaseSafe, Ventuno, declared B2.INT method-6 Q8): 7/7 tests, 72
  calls, exact `HMI1` and `Y_sha256=fc52062e...`; W8 rel_l2 0.0102203/cosine
  0.9999478, Y W8A8 vs native rel_l2 0.0303456/cosine 0.9995402; paired
  prepare median gain 79.9743% (CI95 79.7903–80.0977%). **NO PROMOTION** due
  L2 > 0.02; `PackedCache` unwired, production defaults unchanged.
- **H4 partial**: pinned Q4_0/Q8_0 backbone/mmproj/tokenizer SHA-256 values
  verified against `config/ai/g0-manifest.json`; Omni kit `unittest` 8/8 and
  controlled `voice-sim` replay scored 40/40 (0 unexpected dispatches, 0
  false successes). No speech-accuracy claim; held-out corpus/recordings
  absent.
- **H0.BOARD baseline**: random paired Ventuno P=256 panel: prefill 3.465 s vs
  llama.cpp 2.637 s (paired gain −31.04%, 95% CI −31.66% to −30.89%); decode
  128 7.057 s vs 16.248 s (+56.57%, CI +52.90% to +59.49%); **NO PROMOTION**
  because prefill regressed. Full evidence lives in H0BOARD packet; broader
  prior sprint numbers remain in `docs/ai-sprint.md` and `docs/hmx-rnd.md`.

## Rejected experiments / explicit limits

- B2.HVX, B2.INT, B2.FP16, B3, and C2/C3 are synchronous/probe comparators;
  they are not wired into the production engine (only the earlier explicit
  `omni_bench` HMX W8A8 projection path is dispatchable) and they make no
  end-to-end or llama.cpp promotion claim. B3 and A4 are explicit
  NO_PROMOTION decisions.
- H4.TEXT GREEN remains blocked by the missing locked held-out teacher-force /
  perplexity corpus; H4.VOICE acceptance remains pending because the locked
  500 French recordings and real audio fixtures are absent. The 40 public
  development scenarios are controller-contract evidence only. Existing
  `omni_bench` HMX selection has no CPU retry/automatic fallback and no
  upstream device route; C2/C3 attention and B2/B3 projections are probe-only.
- A4 and C3 evidence artifacts are immutable copies; an H0.BOARD dependency
  symlink to mutable `src/engine/hmx_prefill.zig` was replaced with the
  original reviewed bytes (`7718e926...`) so historical manifests remain valid.
- Method 6 has no discrete DMA stage, no separate compute/rescale timer and no
  internal accumulator trace; B2.INT/B2.FP16 use isolated replays and available
  setup/staging/locked timings only. No performance claim is made.
- The attempted mapped-request RPC path in B2.INT produced dispatcher
  `rc=1`/version-mode-dimension diagnostics on valid projections; the final
  harness uses the approved guarded copied-request convention and preserves the
  raw attempts as an unresolved diagnostic, not a proven cache cause.
- A3.INT/A3.FP16 execution tags record completed drained computation; later
  unlock/release failure can override status without clearing the tag, so
  callers must check both execution and teardown status. No late-teardown fault
  injection is claimed.
- Vulkan hardware remains blocked by `/dev/dri/renderD128` ACL; software lvp
  verification is separate. External vendor 3,736 tok/s prefill is not reproduced
  and no vendor claim is accepted.
- Only one pinned Ventuno V75 board and deterministic fixtures were exercised;
  no firmware, model-directory, system-policy or real household-device change
  was made.

## Reproduction / rollback

From `/home/mfuntowicz/workspace/home`:

```sh
# Re-run the new portable harnesses (hardware case skips without DSP_LIBRARY_PATH)
env -u DSP_LIBRARY_PATH ~/.zig/latest/zig test -O ReleaseSafe -lc -dynamic \
  --test-filter C2 --dep ops -Mroot=tools/ai/c2_attention_probe.zig -Mops=src/engine/ops.zig
env -u DSP_LIBRARY_PATH ~/.zig/latest/zig test -O ReleaseSafe -lc -dynamic \
  --test-filter B2.HVX --dep w8 --dep ops -Mroot=tools/ai/b2_hvx_probe.zig \
  -Mw8=src/engine/hmx_prefill.zig -Mops=src/engine/ops.zig
env -u DSP_LIBRARY_PATH HOME_LFM3_BACKBONE=~/.local/share/home/ai-models/lfm3-omni/backbone/LFM3-Omni-2B-Q8_0.gguf \
  ~/.zig/latest/zig test -O ReleaseSafe -lc -dynamic --test-filter B2.INT \
  --dep w8 --dep ops -Mroot=tools/ai/b2_int_probe.zig \
  -Mw8=src/engine/hmx_prefill.zig -Mops=src/engine/ops.zig
env -u DSP_LIBRARY_PATH HOME_LFM3_BACKBONE=~/.local/share/home/ai-models/lfm3-omni/backbone/LFM3-Omni-2B-Q8_0.gguf \
  ~/.zig/latest/zig test -O ReleaseSafe -lc -dynamic --test-filter B3.INT \
  --dep w8 --dep ops -Mroot=tools/ai/b3_probe.zig \
  -Mw8=src/engine/hmx_prefill.zig -Mops=src/engine/ops.zig
env -u DSP_LIBRARY_PATH ~/.zig/latest/zig test -O ReleaseSafe -lc -dynamic \
  --test-filter C3.INT tools/ai/c3_int_probe.zig dsp/hexagon/hmx/hmx_probe.c
env -u DSP_LIBRARY_PATH ~/.zig/latest/zig test -O ReleaseSafe -lc -dynamic \
  --test-filter C3.FP16 tools/ai/c3_fp16_probe.zig dsp/hexagon/hmx/hmx_probe.c

# H4 development/controller evidence (no speech-accuracy claim)
KIT='/mnt/c/Users/momo-/Documents/ChatGPT/Home Assistant Perso/omni-plan'
(cd "$KIT" && python3 -B -m unittest -v && python3 -B replay.py inputs > /tmp/h4-stimuli.jsonl)
~/.zig/latest/zig build voice-sim -- --kit-dir "$KIT" --out /tmp/h4-actual.jsonl
(cd "$KIT" && python3 -B replay.py score /tmp/h4-actual.jsonl)

# Rebuild the deterministic cDSP skeleton (provider-free)
tools/ai/build_hexagon_hmx_probe.sh /tmp/home-hmx-verify
sha256sum /tmp/home-hmx-verify/libhome_hmx_probe.so
```

For any gate, restore/rollback is ordinary Git history: RED test commits and
GREEN production commits are separate; for example A3.INT is
`14e771071d` → `ee3f268039`, B2.INT is `137c042a83` → `577c385770`, and
B2.FP16 is the test-only `af95829317` characterization commit. Production
defaults remain on CPU; forcing device execution is explicit in the probes.

## Remaining gates and next executable tests

1. **H4.TEXT — blocked at GREEN by missing mandatory assets.** Existing
   dispatchable candidate is the explicit `omni_bench --hmx-q4/--hmx-q8`
   method-6 W8A8 projection path (approved B2.INT kernel), compared against
   CPU and pinned llama.cpp CPU. Before GREEN: freeze the path list and H4
   RED harness for forced CPU/device, automatic short-shape CPU selection,
   reset/continuation/leakage, uneven chunks, interrupted prefill/retry and
   partial-decode recovery; obtain a **locked held-out teacher-force /
   perplexity corpus** (absent; no teacher-forcing/perplexity code exists);
   record the fastest correctly matched upstream device route (absent; the
   current `bench_compare.py record-llama` is CPU-only); and integrate at
   least one newly approved changed path with per-operator
   requested/selected/executed evidence. Auto-fallback on HMX error is not
   implemented: current policy fails closed and resets the whole turn.
2. **H4.VOICE — controller dev evidence passed; acceptance pending.** The
   pinned Q4_0/Q8_0 model pair digests verify, the Omni kit `unittest` passes
   8/8, and controlled `voice-sim` replay scores 40/40 with zero unexpected
   dispatches or false successes. Remaining: connect real Omni raw proposals
   (separately from accepted actions) to the controller simulator, prove the
   intended accelerated paths execute in the Omni workload, and obtain the
   **locked 500 held-out French recordings** plus real audio fixtures for
   end-to-end acceptance. The 40 public development cases are not speech
   accuracy. Missing recordings leave acceptance pending.
3. **DNS** — close the remaining separate dnsd dual-review-fix ledger item with
   a packet-bound DeepSeek + Kimi review of commit `0b47c73` (and any findings)
   before claiming it complete.

No claim is made for the unapproved H4 gates above; no speech-accuracy or
H4 ranking claim is asserted.

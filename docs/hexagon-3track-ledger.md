# Ventuno Q three-track Hexagon gate ledger

Status as of 2026-12-24. This ledger records the completed, dual-reviewed gate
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

Each row's receipts are `<packet>.receipts.json` alongside the packet (or
`<packet>/…receipts.json` for older packets); receipts contain the exact
reviewer invocation IDs, packet SHA-256, revision and empty blockers/changes.
The current repository HEAD is `af9582931733` (B2.FP16 RED harness; measurement
GREEN has no production delta).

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
| A4 | RED approved; GREEN blocked | `A4.RED.r1` (`1fd768b5ea`, packet `91f827e1...`): test-only host/loopback worker harness, 10,302 A1 submissions/34 restarts, 10,000 mixed loopback submissions, expected `MissingResidentDispatch`/`MissingReaderFaultInjection`; GREEN requires Ventuno hardware and remains blocked while board is unreachable. |
| B3 | Not started | Declared tuning experiment on approved B2 variant; conversion loss, startup, scratch, packing cache-key mutation evidence. |
| C3.HVX | RED approved; GREEN blocked | `C3.HVX.RED.r1` (`37b0090732`, packet `685e6938...`): method-11 PIP1 ABI, independent FP64/stage oracles, overlap/fence/reuse/cancellation/release validators and 1,000-run repeatability frozen; unchanged production fails `C3HvxPipelineMethodUnsupportedOrRejected`; GREEN requires Ventuno hardware and remains blocked. |
| C3.INT / C3.FP16 | Not started | W8A8 and FP16 HMX attention comparators remain unimplemented and unapproved. |
| H4.TEXT / H4.VOICE | Not started | No integrated path list, matched text timing, teacher-forced held-out evaluation or Omni voice/controller acceptance claim. |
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
- **H0.BOARD baseline**: random paired Ventuno P=256 panel: prefill 3.465 s vs
  llama.cpp 2.637 s (paired gain −31.04%, 95% CI −31.66% to −30.89%); decode
  128 7.057 s vs 16.248 s (+56.57%, CI +52.90% to +59.49%); **NO PROMOTION**
  because prefill regressed. Full evidence lives in H0BOARD packet; broader
  prior sprint numbers remain in `docs/ai-sprint.md` and `docs/hmx-rnd.md`.

## Rejected experiments / explicit limits

- B2.HVX and C2 are synchronous correctness gates; neither was integrated into
  the production engine or shown to beat llama.cpp in this sprint.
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

1. **A4** — build/freeze a bounded persistent-worker RED harness (session,
   sleeping worker, wake/abort/shutdown, 10,000 mixed submissions, injected
   transient/consecutive/permanent queue errors, host deadline independent of
   blocked RPC); then implement and dual-review GREEN.
2. **B3** — declare one B2 variant (e.g. method-9 HVX or method-6 HMX) and
   freeze a measurement validator for conversion loss, startup, scratch,
   model residency, binary size and mutable cache keys; run matched pairs and
   record NO PROMOTION if criteria miss.
3. **C3.HVX** — freeze RED for pipelined HVX attention with overlap traces,
   delayed-reader/late-write/cancellation/release hazards, safe slot reuse and
   bitwise 1,000-run repeatability before implementing the pipeline.
4. **C3.INT / C3.FP16** — freeze separate HMX attention comparator contracts
   (separate row/column scales and FP32 accumulation for INT; FP16 accuracy and
   timing for FP16) after A3.INT/A3.FP16 and C2; do not share B's K-group
   geometry.
5. **H4.TEXT** — freeze path list/candidate packet, run matched text
   prefill/decode/reset/retry and teacher-forced held-out perplexity; requires
   the locked evaluation corpus/held-out set before any GREEN claim.
6. **H4.VOICE** — run Omni pair with controller simulator, raw proposal vs
   accepted action separation, and locked held-out French recordings; missing
   simulator/model/corpus evidence blocks acceptance.
7. **DNS** — close the remaining separate dnsd dual-review-fix ledger item with
   a packet-bound DeepSeek + Kimi review of commit `0b47c73` (and any findings)
   before claiming it complete.

No claim is made for the unstarted gates above.

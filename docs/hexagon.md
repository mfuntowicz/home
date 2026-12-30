# LFM3-Omni on Hexagon V75

`homed agent` defaults to `--hexagon-int8`: W8A8 for eligible prompt panels
on V75 and FP16 for single-token decode. Use `--hexagon` for FP16 prefill
or `--cpu` for CPU-only chat. There is no automatic CPU fallback.
One-shot `omni-infer` and `omni-bench` use CPU by default; omit the accelerator
flag rather than passing `--cpu`. The [resident assistant](systemd.md#resident-lfm3-omni-assistant)
requires Hexagon INT8 and runs separately from the controller. Attach with
`homed agent --connect` for read-only home tools, or add `--privileged` for
[reviewed changes](configuration.md#local-lfm3-chat). Raw `omni-infer --connect`
has no home tools. Neither client loads a second copy. No external
operator library, QNN graph or converter is required. The `homed` daemon and
its loopback client do not load this backend.

## Build and run

Use Zig from `~/.zig/latest/zig` and a Hexagon Clang with V75, HVX128 and HMX
support (`CLANG` overrides the compiler path). Without `-Dhexagon=true`,
`install-omni` builds the Linux tools without requiring a DSP toolchain.

```sh
export ZIG="$HOME/.zig/latest/zig"
"$ZIG" build test-ai test-engine test-hexagon
"$ZIG" build install-omni -Dtarget=aarch64-linux-gnu -Dcpu=cortex_a55 \
    -Doptimize=ReleaseFast -Dhexagon=true
```

Target the Cortex-A55 instruction set so Linux can schedule the tools on either
CPU cluster. An A78C-only build can fault on cores 4–7, even before `main`.
On the VENTUNO Q, keep `homed` and `omni-infer` together in `bin/` and
`libhome_omni_skel.so` in `lib/` under the same trusted prefix. `homed agent`
uses that directory if `DSP_LIBRARY_PATH` is unset. Set `DSP_LIBRARY_PATH`
for the standalone worker and benchmark. Rebuild and deploy the worker tools
and DSP library together. Older
DSP libraries reject `--hexagon-int8` panels that are not multiples of 64
rows. FastRPC control version 2 rejects mixed V1/V2 deployments before mapping
weights, but matching versions alone do not guarantee the same panel sizes
or schedules.

The worker needs `libcdsprpc.so.1`, cDSP access, unsigned PD support, delayed
FD mapping, QuRT/HAP and at least 4 MiB of VTCM. It uses 8 MiB when available.
Use immutable, locally provisioned model files. `omni-infer` accepts one bounded
prompt on stdin and writes the completion to stdout. It checks the Q4_0 or Q8_0 backbone and
tokenizer against the project pins. This is local evaluation, not a change to
the release manifest or its outstanding blockers.

```sh
export DSP_LIBRARY_PATH=/path/to/trusted/dsp
export HOME_LFM3_BACKBONE=/path/to/backbone.gguf
export HOME_LFM3_TOKENIZER=/path/to/tokenizer.json
printf '%s\n' 'What is the capital of France?' | omni-infer --hexagon --max-tokens 16

# Interactive text chat with the matching V75 worker installed.
homed agent

# Add the matching audio, depth and codec weights for the full benchmark.
export HOME_LFM3_MMPROJ=/path/to/mmproj.gguf
omni-bench --hexagon --threads 4 --warmup 1 --iterations 3 --long-prefill 256 --json
```

The worker packs from GGUF **once at model load**, directly into shared memory.
It does not write to the model store. For faster cold starts, prepare either
weight set offline with `omni-pack` (or `zig build pack-omni --` on a build host).

**Upgrading:** V1 `.hmx` files are incompatible. Repack each configured file
from its unchanged original GGUF under a **new name**, then point the worker
at the new `LFM3HMX2` file. Never overwrite or truncate an existing mapping.

```sh
omni-pack "$HOME_LFM3_BACKBONE" /path/to/backbone-v2.hmx
export HOME_LFM3_BACKBONE_HMX=/path/to/backbone-v2.hmx
omni-pack "$HOME_LFM3_MMPROJ" /path/to/mmproj-v2.hmx
export HOME_LFM3_MMPROJ_HMX=/path/to/mmproj-v2.hmx
```

Keep the original GGUF: each pack is bound to that exact file. Missing, stale
or corrupted explicit packs are errors. Digests detect damage and mismatches,
not an untrusted publisher. Unset `HOME_LFM3_BACKBONE_HMX` before switching
to `homed agent --cpu` or CPU-only `omni-infer`.

In the [inference library](../inference/README.md), `engine.lfm3.Models`
owns the requested graphs and a single device registration. Keep it at a
stable address until every borrowed session is closed. Home's `omni.Adapter`
borrows an `engine.lfm3.Generator` and supplies the native completion port
to `ai.Inference` without HTTP serialization. The adapter admits one active
turn, checks cancellation and deadlines, and does not
silently replace failed Hexagon work with CPU output. Supplying a port does
not by itself certify hardware placement. The benchmark uses the same model
owner and reports registration separately from timed graph execution.
Choose one accelerator flag; neither Hexagon mode can be combined with GPU
execution.

Both Hexagon modes block the host between mailbox checks. On Linux the
default is a timed `io_uring_enter` wait, with ordinary sleep if the ring or
timed entry is unavailable. Use `--hexagon-sleep` to force ordinary sleep.
These are timed rechecks, not completion notifications: the DSP publishes a
shared-memory reply, not a Linux event. Only a matching reply permits reuse.

`omni-bench --json` reports `hexagon.wait_mode` (`io_uring_timer` or `sleep`).
Decode stages include `tokens_per_s`. `cpu_ns` is process CPU time across
threads and `device` records DSP microseconds for the same observation(s)
as the median wall time. Neither includes the preceding context preparation.

## W8A8 text prefill

This is the default for `homed agent`. To select it for `omni-infer` or
`omni-bench`, use `--hexagon-int8` **instead of** `--hexagon`.
It requires the text backbone and an 8 MiB VTCM grant for
integer commands. A smaller grant makes those commands unavailable, not a
request to retry them on the CPU. Both modes use the same Q4_0 or Q8_0 GGUF
and unchanged V2 INT4 `.hmx` packs. No new pack is needed.

```sh
omni-infer --hexagon-int8 --max-tokens 16 < prompt.txt
```

With `--hexagon-int8`, text prefill uses W8A8 for eligible projections
(including QKVG) and feed-forward layers in panels of **33 to 512 live rows**,
inclusive. No row alignment is required. Panels of up to 32 rows, including
trailing panels, stay FP16, as do Flash attention and single-token decode.

Panels of 33–63 rows now use W8A8 instead of FP16. A 65-row panel now uses
W8A8 for all 65 rows instead of switching to FP16 for the last row. Rounding
can change logits and generated tokens. Evaluate quality on your own prompts
or use `--hexagon` for FP16 prefill.

With `--hexagon-int8`, the worker pairs consecutive panels within **one
prompt**. The end position is the current session position (including any
existing prefix) plus the rows in both panels.

1. While at least 1,024 rows remain and the pair would end at or before
   19,456, process two 512-row panels together.
2. If 512–1,023 rows remain and the pair would end at or before 19,968,
   process two 256-row panels together once.
3. Process all remaining rows serially under the same precision rules.

The limits leave room for the second panel's full KV history. Only one DSP
command runs at a time. The host prepares inputs and processes results for
the other panel during DSP execution, finishing dependent work in the gaps
between commands. Pairing never batches separate prompts or reuses a prompt.

When a pair ends the prompt, the last full-attention layer keeps every key
and value from both panels in prompt order. A single Flash command returns
attention results for the last 64 queries of two 512-row panels or the last
256 queries of two 256-row panels.
The host checks and gates that reply before committing either panel's keys
and values to the cache.

When a W8A8 panel ends the prompt and has more than 64 live rows, only its
last 64 rows are needed for the output projection of the last attention
layer and the subsequent feed-forward layers and final convolution. This
preserves the seven-tap convolution history for decode and produces the full
vocabulary logits for the final token. Panels of 64 rows or fewer use all
live rows. Neither shortcut applies when more prompt rows follow.

Session callers can append token IDs, embeddings or a token prefix, audio
embeddings and token suffix in order. Inputs must not alias the logits buffer;
neither may alias model or session storage, including scratch. Invalid requests
leave the prefix and logits unchanged. A failure during execution, including
cancellation, clears the turn and logits rather than retrying a panel.

## Measuring text prefill by prompt length

Run the sweep on the same board with the baseline and candidate builds,
using each build's matching DSP library. Save the baseline as `baseline.json`
and the candidate as `prefill.json`. Keep the same backbone GGUF, packed
`.hmx` file, accelerator mode, length order, warmups, measured iterations,
thread count and CPU affinity. For a fixed four-core run, prefix both commands
with `taskset -c 0-3` and add `--no-placement`. For separate FP16 or CPU
comparisons, substitute `--hexagon` or omit the accelerator flag, respectively.

```sh
omni-bench --hexagon-int8 --threads 4 --warmup 3 --iterations 5 --json \
    --prefill-lengths 32,64,128,256,512,1024,2048,4096,8192,16384 > prefill.json
jq -c '
  .stages[] | select(.name | test("^lfm3_text_prefill_[0-9]+$")) |
  {run: input_filename, tokens: .metrics.tokens, status, backend, tokens_per_s}
' baseline.json prefill.json
```

`--prefill-lengths` accepts up to 64 distinct lengths from 1 to 32768, in the
given order. It loads the backbone once and ignores tokenizer and media paths.
Do not combine it with GPU, audio, synthetic product, decode or `--long-prefill`
options. Each length gets its own warmups and measured iterations. Each run
resets the session and processes one complete prompt (BOS then repeated fixed
prompt IDs) with no cached prefix. Wall time covers the call from token IDs
through all final vocabulary logits, excluding setup, reset and output
validation. Every run must reach the requested position and produce finite
logits; both Hexagon modes also require device work in every run.

The top-level `backend` records the request. With `--hexagon-int8` it is
`cpu+hexagon-int4-w8a8-fp16`. A stage reports that label only when its timed
samples use integer commands, even if they also use FP16. A Hexagon stage
without integer work (for example, a 32-token prefill) reports
`cpu+hexagon-int4-fp16`.

Each `lfm3_text_prefill_<N>` stage reports `backend`, `metrics.tokens`,
`median_ns` and `tokens_per_s` (`N × 10⁹ / median_ns`, excluding warmups).
Check that every requested length has `status: "measured"` in both files.
Compare `tokens_per_s` at each matching token count, including 32 and 64.
Report the change for every length: a group minimum can hide both gains and
regressions at faster lengths.

Hexagon stages also report
`device.projection_us`, `device.ffn_us` and `device.attention_us` from device
counter deltas for the sample selected by wall time. For even iteration counts,
the two middle wall-time samples are averaged for both wall and device times.
Use **end-to-end wall time** for throughput. Device counters include DSP work
that overlaps host execution; do not add them to host times.

For a diagnostic run, add `--profile-out PATH` to capture only the final
measured run of the last length. Projection events and stage times count each
wall-time interval once. During paired execution, host work keeps its own
time; the command is charged for submission and only the wait left afterward.

## Measuring native text decode

```sh
omni-bench --threads 4 --decode-tokens 8 --long-prefill 256 --long-decode 8 \
    --warmup 1 --iterations 3 --json
```

Run as shown for CPU, then add `--hexagon-int8` for V75. Keep the model,
thread count and CPU affinity the same. Backend selection is explicit: the
worker neither switches by context length nor retries failed DSP work on CPU.

After a nine-token prompt, `lfm3_text_decode` times one step,
`lfm3_text_decode_loop` times eight steps with fixed token IDs and
`lfm3_text_decode_loop_greedy` includes finite checks and greedy selection.
The lowest token ID wins ties.
`lfm3_text_decode_after_prefill` times eight fixed-ID steps after 256 tokens.
Compare `tokens_per_s` for matching stages: only decoded tokens and decode
wall time count. Prefill is timed separately.

## What runs where

- Zig derives the projection and attention families from the model manifest at
  compile time. Dimensions, tile counts, weight spans and schedule choices are
  constants. Active panel lengths and the visible KV prefix are bounded inputs.
  The device accepts catalog IDs, not user-specified matrix geometry.
- The shared packer orders each 32×32 tile by HMX lane **before** quantization.
  Each pair of tiles occupies 1,152 bytes: 64 FP16 scales followed by the INT4
  weights, with one scale per 32 weights. HVX `vlut16` expands the codes and
  broadcasts scales. DMA and three persistent DSP workers stage packed weights,
  decoded tiles and outputs around HMX operations.
- During multi-row text prefill, the host reads FP16 replies and stages the next
  FP16 input directly in shared memory. Reductions, residuals and recurrent state
  stay in FP32. For both prefill panels and single-row native text decode,
  profiles show query, key, value and gate (QKVG) as one combined projection
  (`m=3088`, `k=2048`). With 8 MiB of VTCM, the DSP streams all four together
  during decode. With a smaller grant, it runs them sequentially within the
  same command.
- For W8A8, the DSP requantizes packed INT4 weights to signed 8-bit values
  and quantizes activations per row. HMX accumulates integer products and
  the DSP rescales results to FP16. Only the DSP pads partial dense packets
  to 64 rows, in private scratch space. Host buffers, attention, the KV cache,
  convolution history and reported lengths count only live rows.
  At 512 rows, a W8A8 projection, including QKVG, runs at full height in
  one pass. A W8A8 FFN command processes a 512-row panel in smaller groups
  of rows.
- For single-token text decode, the CPU can split the four KV groups across
  the worker pool from 128 visible positions. With Hexagon, the host can use
  the pool to stage KV history from 256 visible positions when supported.
  With 8 MiB of VTCM, full and sliding-window Flash stage only the live rows.
  Full attention streams history in 512-row stripes, feeding all four groups
  from each stripe, including a short final stripe, before reusing its buffer.
- Attention streams tiles, tracks online softmax state and uses a 64 KiB
  exponential lookup table in VTCM. HMX rescales the running value sum. The
  graph supplies the rotated queries and chronological KV prefix. The second
  panel of a pair sees the first panel's staged KV without advancing the cache
  early. The host checks each attention reply before committing the KV it
  covers, including both panels for a shared final reply. Depth attention
  is bidirectional; causal and sliding-window attention retain their masks.
  With 8 MiB of VTCM, full and sliding-window text Flash stage the entire
  output in VTCM for every panel from 32 through 512 query rows, including
  nonmultiples of 32. Queries, outputs and masks use the live row count.
  The DSP publishes the result only after all head groups pass validation,
  so a late error never exposes a partial reply.
  When the input also fits in VTCM, the DSP stages it and uses the short
  path for up to 512 past keys (255 for sliding-window attention). At 512
  query rows, the short path overlaps Q, K and V transfers with packing.
  At that same height, full attention with at least 1,024 past keys in
  multiples of 512 streams K and V through two 512-row buffers. Both
  512-row paths reuse query storage for output. For the final 64 queries
  of two 512-row panels, Flash keeps the same 512-row reduction boundaries
  for softmax and value accumulation.
- One FFN command runs the up and gate projections, applies SwiGLU with an HVX
  magnitude lookup, then runs the down projection. Only the model-width input
  and result cross the mailbox. Profiles group the command under `hexagon_ffn`.
  For single-token text decode, the resident FFN processes only the live
  lane using the existing INT4 pack and FP16 activations. It starts the up
  projection with smaller DMA transfers and aligns the HMX streams so that
  each deep packet stays inside a single CRM page.
- Zig owns model mappings, session state, cancellation and FastRPC. Registration
  maps shared memory once for the resident graphs. The DSP poller consumes sequenced commands
  and publishes replies after completing the output; no per-tile RPC is required.
  Embedding gathers, normalization, gates, fixed FSQ affine, other non-offloaded
  graph operations and sampling remain host work.

## Interpretation

Do **not** expect identical bits, logits, tokens or waveforms. The INT4 layout
uses lossy requantization even for a Q4 source. Check finite outputs and numerical
error against independent FP32 computations, then evaluate downstream quality
on representative prompts and audio. The portable tests exercise the production
schedules with simulated instructions, not V75 performance. For a device
check, cross-compile from the repository root and run the resulting executable
on V75 hardware with the same DSP library:

```sh
zig build-exe -target aarch64-linux-gnu -mcpu cortex_a55 -O ReleaseFast \
    -fllvm -lc -dynamic --dep ring_wait -Mroot=inference/src/omni_device.zig \
    -Mring_wait=inference/src/platform/ring_wait.zig
```

Compare matched `omni-bench` runs with and without `--hexagon`; separate
prefill from single-token decode and setup from steady-state execution.

This is an independent implementation of techniques described by Zixu Hao et
al., [*Scaling LLM Test-Time Compute with Mobile NPU on Smartphones*](https://arxiv.org/abs/2509.23324v1)
([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), informed by
[HTP Ops Library at 85eb88e](https://github.com/haozixu/htp-ops-lib/tree/85eb88edcafd35afff1a43606a4c47eec9a0ca0b).
The pinned repository has no root license and contains restricted headers;
no upstream source is vendored. The operator layer uses the toolchain's
Qualcomm intrinsics and V75 instructions directly, without QNN. The paper's
operation-level results are not measurements of this model or board.

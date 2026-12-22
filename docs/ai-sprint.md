# AI sprint progress — Ventuno Omni

Source plan: `/mnt/c/Users/momo-/Downloads/Ventuno-Omni-Plan.md`

## Operating rules

- Implementation coding steps use `openai-codex/gpt-6.3-astra:xhigh`.
- Every coding phase is reviewed by both `huggingface/deepseek-ai/DeepSeek-V4.1-Flash-1214:max` and `huggingface/moonshotai/Kimi-K3.1-Pro:max` before acceptance.
- Performance-sensitive changes require a before/after measurement on the same machine, command and input shape.
- Intermediate commits are focused and only created after verification is green.
- Correctness first, security second, performance third. No raw audio, prompts, household names or credentials in logs or exported telemetry.
- G0 asset/weight downloads are offline provisioning; no runtime downloader.

## Gate map

| Gate | Status | Notes |
| --- | --- | --- |
| G0 — Reproducible inputs | in progress; engine foundation green, input selection partially blocked | Engine loader/CPU/voice/manifest landed. zztok license is author-owned (no blocker); LFM3 tokenizer support, redistribution review, llama.cpp flags and platform pins remain open. Wake word and Silero VAD are deferred to late G4W/G4V |
| G1 — Direct speech feasibility | pending | Requires provisioned model pair, reference runner and frozen LFM3-Omni operator inventory; push-to-talk without wake/VAD |
| G2 — Device authority | pending | Existing homed policy/resolver tests are baseline; voice submit boundary is now present |
| G3 — Board and acoustics | pending | Ventuno probe facts recorded in source plan; CPU engine not yet run on board acoustics; PTT/recorded fixtures only |
| G4 — Native text inference | pending | Requires G0/G1 and LFM3 tokenizer/template implementation |
| G4W — Wake-word model (late gate) | pending | Deferred from G0/G1; candidate openWakeWord `hey_jarvis_v0.1.onnx` + shared mel/embedding models; offline export only and CC BY-NC-SA weight review required |
| G4V — Silero VAD model (late gate) | pending | Deferred from G0/G5; pin official Silero version/weights and native offline import |
| G5 — Native speech input | pending | G4V Silero VAD + Omni preprocessing/audio encoder |
| G6 — Native speech output | pending | Depth model + LiquidCodec |
| G7 — Production backend selection | pending | CPU/Vulkan/NPU comparison |
| G8 — Shadow operation | pending | Locked corpus + 72-hour soak |
| G9 — Supervised pilot | pending | One named bench light |

## G0 engine foundation (completed code slice)

### Landed surface

- `src/engine/tensor.zig`, `src/engine/gguf.zig`, `src/engine/gguf_tests.zig`
  - Checked GGML/GGUF `DataType` block/byte sizing, checked shape/byte arithmetic and alignment.
  - Read-only `PROT_READ` + `MAP_PRIVATE` mmap GGUF loader: positional header/metadata/tensor-directory validation before mapping, owned metadata, non-owning tensor views, architecture/metadata/tensor inventory, optional pinned size/hash/architecture/tensor requirements, malformed-input rejection.
  - Synthetic GGUF fixtures cover valid no-copy mapping and corrupt/truncated/duplicate/overlap/out-of-range/type/alignment/block-divisibility failures.
- `src/engine/arena.zig`, `src/engine/threadpool.zig`, `src/engine/kernels.zig`, `src/engine/cpu_bench.zig`
  - Borrowed aligned bump arena with checkpoints, rewind, checked allocation, optional secure wipe and high-water metrics.
  - Fixed persistent fork-join pool with caller participation, bounded spin + futex wake, tile work-stealing, deterministic boundaries, cancellation/deadline drain, nested-dispatch rejection and clean shutdown.
  - Allocation-free F32 matvec/matmul and Q8_0 dot/dequant/matvec reference kernels with nonfinite/alias/overflow/shape checks.
  - ReleaseFast microbenchmark harness.
- `src/ai/voice.zig` + `tests/voice_test.zig`
  - Strict bounded `set_light`, `read_temperature`, `ask`, `decline` parsing; no eval/raw command execution.
  - Bounded per-turn candidate snapshots, proposal/read states, deterministic model-input helper with synthetic labels only, typed `SubmitEffect` validated against both exposed candidates and fresh resolver state.
  - Rejects unexposed/unrelated devices, stale reads, cross-turn/replayed effects, cancellation and ambiguous/unanswerable clarification.
- `src/engine/manifest.zig` + `config/ai/g0-manifest.json`
  - Strict 8 KiB validator and pinned manifest for GGUF pairs, base model config/tokenizer/template/processor files, llama.cpp and zztok revisions, runtime constraints and explicit blockers.
- `src/engine/root.zig` + `build.zig`
  - Engine module and test registration; `voice_tests`; `engine_unit_tests`; `bench-engine` step.

### Verification

- Debug full gate after all fixes, invoked from `src/` so every test binary rebuilt:
  - `~/.zig/latest/zig build test -j1 --summary all` → **82/82 steps, 742/742 tests passed, RC=0**.
  - Engine tests: 31 pass; voice tests: 17 pass; existing AI tests: 19 + 8 pass; runtime tests: 97 pass.
- ReleaseSafe:
  - `~/.zig/latest/zig build -Doptimize=ReleaseSafe -j1 --summary all` → **8/8 steps, RC=0**.
  - `~/.zig/latest/zig build test -Doptimize=ReleaseSafe -j1 --summary all` → **82/82 steps, RC=0**, engine 31 pass (cached suites reported cached).
- Cwd independence: manifest tests pass from repo root, from `src/`, and when running the compiled engine test binary from `/tmp`.
- `git diff --check` → RC=0.

### Benchmark before/after

Command for both runs: `~/.zig/latest/zig build bench-engine -Doptimize=ReleaseFast` (warmup 3, 15 measured iterations, median; GB/s is logical tensor traffic).

| Case | Before | After | Result |
| --- | ---: | ---: | --- |
| `pool_fill` 2T | 8039 ns | 2330 ns | 3.45× faster |
| `pool_fill` 3T | 29785 ns | 2480 ns | 12.0× faster |
| `pool_fill` 4T | 49179 ns | 2438 ns | 20.2× faster |
| `pool_fill` 6T | 55488 ns | 2776 ns | 20.0× faster |
| `pool_fill` 8T | 69152 ns | 39493 ns | 1.75× faster |
| `q8_0_matvec` 2T | 112647 ns | 107451 ns | 4.6% faster |
| `q8_0_matvec` 6T | 43627 ns | 45839 ns | ~5% slower (within run variance; monitor) |
| `q8_0_matvec` 8T | 92321 ns | 41076 ns | 2.25× faster |
| `f32_matmul` 6T | 48277 ns | 47694 ns | 1.2% faster |
| `f32_matmul` 8T | 97559 ns | 32098 ns | 3.04× faster |

The optimizer added bounded 512-iteration spin, sleeper-aware futex wakes, cache-line separation for publication/completion and four-tile claims for larger jobs. It preserves exact tile boundaries, cancellation drain and 1–8-thread test coverage. The 6T Q8 result is not a claimed win; keep the CPU baseline and re-measure after target/AArch64 work. No optimization is accepted solely from a synthetic benchmark.

### Dual review trail

1. **Round 1 — DeepSeek-1214:** priority 1 `u8` overflow/panic in voice location handles (`a257`/`a999`). **Kimi-K3.1:** clarification prompt default used room instead of pending request area; duplicate temperature/indistinguishable light candidates asked an unanswerable clarification.
   - Fixed by `VoiceReviewFixAstra` (Astra xhigh); voice tests grew from 12 to 17. Handles widen to `u16` with bounds; prompt default uses pending request area in clarification; unanswerable duplicates reject with `AmbiguousTarget`.
2. **Round 2 — Kimi-K3.1:** PASS, no findings. **DeepSeek-1214:** manifest fixture lookup depended on process cwd.
   - Fixed by `ManifestCwdFixAstra` (Astra xhigh); fixture lookup searches test-executable ancestors then invocation cwd, propagates non-`FileNotFound` errors and fails closed.
3. **Final sign-off — DeepSeek-1214 + Kimi-K3.1:** both PASS on the manifest cwd fix; no remaining findings.

### Inputs and blockers (not silently approximated)

- LFM3-Omni-2B-GGUF revision `d508b88f08a5b4286f2d2805a6a8d69a0ff44c72`:
  - Q4_0 backbone `1,049,617,920` bytes, SHA-256 `6d2273a383b92dd7c5db0eb4c8dfeae13e805b485a6621c4b391ae179c2b5f28`.
  - Q8_0 backbone `1,846,240,768` bytes, SHA-256 `59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4`.
  - Q4_0 projector `270,576,544` bytes, SHA-256 `c7341273f1757b33ccd9e6f8b17007eb81307d26c90d8c36c22efb45fd3d82eb`.
  - Q8_0 projector `506,842,528` bytes, SHA-256 `8a25f9d1931244429de404fccacfb7fb933970a36aa5688d2f5069f29c6b27b1`.
- Base model `LiquidAI/LFM3-Omni-2B` revision `481be81f08f3a8f6bec402b3f413a8f07fa9f660`; six config/tokenizer/template/processor files are pinned in the manifest.
- Reference llama.cpp v0.8.0 commit `8642541b255bfb5dc39cd351a178be09013a55d6`; build flags remain unrecorded because no runner is provisioned yet.
- zztok revision `df6e55008d4ca884879000f22ab406d0ef80c022788f50e40bfa6543502a1e50`: **author-owned by the project owner; license accepted, no longer a blocker.** Pinned compiler still targets a different tokenizer pipeline. LFM3 `tokenizer.json` is byte-level BPE with 124,893 base vocab entries, 293,320 merges, 140 added tokens, null normalizer, Split+ByteLevel pre-tokenizer, ByteLevel post-processor/decoder; upstream zztok LFM3 compiler/fixture support remains pending.
- **G4W wake-word candidate (found):** openWakeWord release `v0.5.1` assets:
  - `https://github.com/dscripka/openWakeWord/releases/download/v0.5.1/hey_jarvis_v0.1.onnx` — `1,271,370` bytes, SHA-256 `94a13cfe60075b132f6a472e7e462e8123ee70861bc3fb58434a73712ee0d2cb`.
  - Shared `melspectrogram.onnx` — `1,087,958` bytes, SHA-256 `ba2b0e0f8b7b875369a2c89cb13360ff53bac436f2895cced9f479fa65eb176f`.
  - Shared `embedding_model.onnx` — `1,326,578` bytes, SHA-256 `70d164290c1d095d1d4ee149bc5e00543250a7316b59f31d056cff7bd3075c1f`.
  - The docs page `docs/models/hey_jarvis.md` describes the classifier but omits a download link; the official release assets and `openwakeword/__init__.py` `MODELS` table provide the model. `hey_jarvis.md` says the classifier is a two-stage 3-layer MLP (1,536 -> 64 -> 64 -> 1) with LayerNorm/ReLU/Sigmoid and conditional verifier. The release also has `.tflite` siblings. **License:** code Apache-2.0; included pretrained weights are CC BY-NC-SA 4.0 (non-commercial), so owner must accept or replace before redistribution.
- **G4V Silero candidate:** official upstream Silero VAD version/weights still need pinning; openWakeWord v0.5.1 ships `silero_vad.onnx` (`1,807,522` bytes, SHA-256 `a35ebf52fd3ce5f1469b2a36158dba761bc47b973ea3382b3186ca15b1f5af28`) as a comparison fixture. Silero VAD is MIT-licensed; verify the exact upstream version before pinning.
- Wake-word and Silero VAD offline conversion are deferred to **late G4W/G4V gates**; they no longer block G0/G1 or push-to-talk G2/G3/G4.
- No Q8/Q4 GGUF files are provisioned in the repository; runtime must never download them.
- G0 is therefore **not** marked complete: remaining blockers are LFM3 tokenizer support, LFM redistrib review, llama.cpp build flags and platform pins. Wake/VAD blockers were intentionally moved to G4W/G4V, and zztok's license blocker was removed.

## G1 operator inventory investigation

Derived from LFM3-Omni pinned config and sources: `config.json` (revision `481be81f...`), HF `modeling_lfm3.py`, `modeling_lfm3_omni.py`, `modeling_liquid_codec.py`, `feature_extraction_lfm3_omni.py`, `configuration_liquid_codec.py`, and llama.cpp commit `8642541b...` (`src/models/lfm3.cpp`, `src/models/lfm-base.cpp`, `tools/mtmd/models/lfm3a.cpp`, `lfm3a-gen.cpp`, `conversion/lfm3.py`).

### Required operators (LFM3-Omni only; vision excluded)

- **Tensor/layout:** shape/view/reshape, transpose, contiguous copy, concat, slice, pad, repeat/broadcast, cast, select/where, arange/positions, gather-by-index.
- **Linear/quantization:** Q4_0, Q8_0 and Q6_K block dequantization; quantized matvec/matmul; F32 matmul with bias; tied embedding matmul. The pinned Q4_0 backbone's `token_embd.weight` is Q6_K; Q8_0 backbone is all Q8_0/F32. Vision-only F16 tensors are excluded.
- **Norms/activations:** RMSNorm (including per-head and per-codebook), LayerNorm with affine/bias, softmax with FP32 accumulation, SiLU/SwiGLU, GELU-erf, sigmoid, exp, log1p/log10, clamp, rsqrt, division.
- **Attention/state:** Q/K/V/O projections, GQA head repetition, Q/K RMSNorm, RoPE (partial rotary 0.5 + theta 1e6 on full text attention; full rotary + theta 1e4 on sliding text attention; NEOX + theta 1e6 on audio; full rotary 1.0 + theta 1e6 on depth/codec), causal/sliding-window/bidirectional masks, KV append/roll/window, attention scale, per-head sigmoid gate. Text: 24 layers, 16 heads/4 KV, head 128, 5 sliding (window 256) + 6 full; audio: 8 heads/4 KV, window 32; depth: 32 heads/8 KV, head 32, bidirectional; codec: 8 heads/2 KV, head 64, window 30.
- **Short convolution/sequence:** causal depthwise Conv1d with persistent state (kernel 3 audio encoder, kernel 7 text/codec), linear in-proj producing `b,c,x`, elementwise `b*x` / `c*conv`, out-proj, conv-state rollback/reset with KV state. Text 13 conv layers; audio encoder 10 conv layers; codec decoder 5 conv layers.
- **Audio front end:** Hann window, real FFT (400 samples, 16 kHz), power spectrum, 128-band Slaney mel matmul, log10/clamp/scale, streaming overlap/right-pad and frame accounting (hop 160, floor -12, offset 4, divisor 4; 99 frames/s, `ceil(F/8)` encoder positions).
- **Audio encoder/projector:** stride-2 Conv2d (3x3, pad 1) full and depthwise, 1x1 Conv2d/Conv1d, SiLU, flatten+transpose, linear projection; 17-layer LFM2 hybrid (10 conv + 7 sliding attention); projector LayerNorm -> linear 768->2048 -> GELU-erf -> linear 2048.
- **Depth decoder/sampling:** linear 2048 -> 12*1024; codebook embeddings (12 x 2017 x 1024) and feedback table (12 x 2017 x 2048); mask select/add; 3 bidirectional full-attention LFM3 layers; per-codebook RMSNorm + tied logits; MaskGIT 3 passes of 4 codebooks; temperature/top-k/repetition-penalty sampling; EOS detection; codebook feedback sum.
- **LiquidCodec decoder:** FSQ code lookup (`[8,7,6,6]` levels, 12 codebooks), linear projections (quantizer dim 256, decoder width 512), nearest-exact upsample by 6, 8-layer LFM3 decoder (5 conv + 3 sliding attention, sandwich norm, window 30), output linear 512 -> 1282, exp/log-magnitude and cos/sin polar, IRFFT 1280, Hann synthesis window, overlap-add/fold, envelope fold/divide, trim/tail, 24 kHz PCM output at 1,920 samples per 80 ms frame.
- **Runtime/front end:** zztok BPE tokenize/detokenize and LFM3 chat template; strict tool-call parser; top-k sampling/output loop; read-only mmap validation; cancellation/deadline; backend placement and explicit CPU fallback.

### GGUF header audit (partial 64 MiB ranges, pinned revision `d508b88f...`)

- **Q4_0 backbone:** 287 tensors: 153 `Q4_0`, 131 `F32`, 1 `Q6_K` (`token_embd.weight` shape `[2048, 128000]`), count includes norms/rope; 24 text blocks (`blk.0..23`). **Q6_K is required for the Q4_0 pair** unless the token table is dequantized once at load.
- **Q8_0 backbone:** 287 tensors: 153 `Q8_0`, 133 `F32`; `token_embd.weight` is `Q8_0`.
- **mmproj metadata:** `clip.audio.block_count=17`, `embedding_length=768`, `feed_forward_length=1792`, `head_count=8`, `head_count_kv=4`, `window_size=32`, `num_mel_bins=128`, projector `lfm3a`; `clip.gen.audio.block_count=3`, `embedding_length=1024`, `feed_forward_length=2816`, `head_count=32`, `head_count_kv=8`, projector `lfm3a_gen`. Raw HF `audio_encoder_config.intermediate_size=2560` is auto-adjusted to 1792 in the GGUF.
- **Q4_0 mmproj tensor categories (458 total):** audio encoder 157 (58 F32 + 99 Q4_0), audio extras 13 (12 F32 + 1 Q4_0), projector 12 (8 F32 + 4 Q4_0), depth 43 (16 F32 + 27 Q4_0), codec 100 (49 F32 + 51 Q4_0), vision 133 (excluded; 49 F32 + 82 Q4_0 + 2 F16). Q8_0 mmproj mirrors these counts replacing Q4_0 with Q8_0; F16 remains vision-only.
- **Layer/tensor mapping verified:** text blocks have `blk.N.shortconv.{conv,in_proj,out_proj}` on 13 conv layers and `attn_{q,k,v,output,gate}` + q/k norms on 11 attention layers; audio blocks use `a.blk.N.conv_{dw,pw1,pw2}` or `attn_{q,k,v,out}`; depth uses `a.gen.code.blk.0..2` plus `a.gen.code.{embd,head_norm,out_embd,mask_embd}`; codec uses `a.gen.wav.tfm.blk.0..7` plus `quant.first.*`.

**Deferred:** Silero VAD graph ops are pinned/exported at G4V; openWakeWord graph ops at G4W (`melspectrogram.onnx` + `embedding_model.onnx` + `hey_jarvis_v0.1.onnx`: convolution backbone plus fully-connected/LayerNorm/ReLU/Sigmoid conditional verifier). Neither is in the G1 mandatory operator set.

## G2 device-authority audit (kit found)

The companion kit exists outside the repo at `/mnt/c/Users/momo-/Documents/ChatGPT/Home Assistant Perso/omni-plan/Ventuno-Omni-Kit.zip` (it was not in `Downloads/`). Extracted to a temporary directory only for inspection; no kit binaries or recordings were added to the repository.

- `home.json` revision 41: devices `k1`, `s1`, `s2` (lights), `t1`, `t2` (temperature), private `x1` (no allowed operations); endpoints `mic_k`, `mic_s`, `mic_u`.
- `cases.fr.jsonl`: 40 cases — FR01–FR26 ordinary inputs and FR27–FR40 injected faults (`move_before_commit`, `revoke_before_commit`, `cancel_before_commit`, `deadline_before_commit`, `duplicate_request`, `ack_only`, `wrong_device_observed`, `stale_sample`, `cancel_after_dispatch`, `capture_gap`, `late_foreign_reply`, `muted`, `during_playback`, `malformed_tool`).
- `replay.py` is a host-side scorer/contract runner, not an engine. Its own tests pass: `python3 -B -m unittest -v` → 8/8 OK.
- Existing repository authority coverage already includes: 17 voice boundary tests (`voice_tests`), command dedup/conflict/retention, remote grant and policy revalidation, deadline/revision/persistence checks, restart reconciliation, and simulator protocol tests in `core_tests`/`runtime_tests`.
- Remaining G2 gap: no host simulator/controller adapter yet consumes the 40 development rows with controlled model-boundary proposals and emits scored `actual.jsonl`; the reference model pair and tokenizer are still not provisioned. Existing unit tests are baseline evidence, not the 40-case replay result.

## G3 partial — Ventuno target CPU baseline

- Copied `src/engine/{arena,cpu_bench,kernels,threadpool}.zig` to `/tmp` on Ventuno, built with the board's Zig 0.17.1 (`zig build-exe cpu_bench.zig -O ReleaseFast`) and ran. The temporary directory was removed afterward.
- Median release results (warmup 3, 15 iterations):

| Case | 1T | 2T | 3T | 4T | 6T | 8T |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `q8_0_matvec` ns | 1,511,403 | 775,467 | 461,301 | 361,406 | **239,583** | 262,551 |
| `f32_matmul` ns | 1,410,049 | 1,084,165 | 642,655 | 429,270 | 406,093 | **377,968** |
| `pool_fill` ns | 7,812 | 19,010 | 60,625 | 25,573 | 66,250 | 50,677 |

- Target throughput is much lower than the host baseline and not yet optimized for AArch64. 6 threads is best for Q8_0 matvec; 8 threads is marginally best for the synthetic F32 matmul. Pool-fill overhead is still significant; profile CPU topology/power/clock/codegen before changing defaults. This is synthetic engine evidence only, not a model latency claim.
- Blocking G3 completion: no provisioned model pair/reference replay, no wake/VAD fixtures, no microphone/acoustic capture run, and no disconnected-boot run. GPU/NPU package probes are already recorded in the source plan; QAIRT is not installed and Adreno Vulkan requires scoped `render` access.

## Next sprint actions

1. Provision the Q8_0/Q4_0 GGUF pair and a pinned llama.cpp reference runner for G1; record build flags and per-layer reference fixtures.
2. Audit the G1 operator inventory above against actual GGUF tensor names/shapes and add scalar operator fixtures before any kernel implementation; freeze the minimum set.
3. Extend zztok for the pinned LFM3 tokenizer fixture (author-owned, no license blocker); verify bit-identical IDs/decode against Hugging Face reference and llama.cpp.
4. Run G1 direct speech feasibility (30 development commands) with push-to-talk/recorded fixtures, then G2 device-authority hardening and G3 board/acoustics.
5. After G4, implement late G4W wake word using the found `hey_jarvis_v0.1` assets (subject to owner review of CC BY-NC-SA 4.0 weights) and G4V Silero VAD conversion; only then enable always-on wake/VAD gating.

## Commit log

- `f380deb` `feat: add native inference engine foundation` — G0 engine/tensor/GGUF, CPU arena/pool/kernels/bench, voice boundary and manifest, dual-review fixes, sprint evidence.
- `578b946` `docs: defer wake/VAD gates and inventory LFM3 operators` — defer wake/Silero to late G4W/G4V, remove zztok license blocker, pin `hey_jarvis_v0.1` candidate, freeze LFM3-Omni operator inventory, update manifest/tests.

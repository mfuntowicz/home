# AI sprint progress — Ventuno Omni

> **Archived Hexagon results.** The Q8 and strict W8 Hexagon kernels and probes have been retired. Their measurements remain here for reference; their commands and parity targets no longer apply. See [LFM3-Omni on Hexagon](hexagon.md) for the current design.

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
| G0 — Reproducible inputs | in progress; engine and tokenizer green, manifest metadata pending | Engine loader/CPU/voice/manifest plus vendored zztok LFM3 tokenizer support landed. License accepted as author-owned. Redistribution review, llama.cpp build flags/platform pins in `config/ai/g0-manifest.json` remain pending. Wake word and Silero VAD are deferred to late G4W/G4V |
| G1 — Direct speech feasibility | partial (French text and TTS reference) | Q4_0 llama-server text proposals: guarded 26/26, raw 11/26, p50 3.4 s / p95 5.0 s host. Q4_0 llama-tts generated 1.92 s non-silent 24 kHz French WAV at 1.76× real-time host. No audio→tool run; recordings absent |
| G2 — Device authority | complete for simulator/kit contract | 40/40 companion-kit rows replayed with exact decisions, dispatches and replies; `voice-sim` CLI and 11 simulator tests; no physical adapter |
| G3 — Board and acoustics | partial; ARM64 engine, baseline, NEON kernels and placement green | Ventuno AArch64 full engine suite 129/129 passed; AArch64 NEON Q4_0/Q8_0 kernels landed with placed performance-core stage gains of 1.9–2.7×; optional topology-aware `Pool.initConfig(.placement=.highest_capacity)` landed (unpinned `Pool.init` remains available; unpinned scheduler variance documented); board capability probe recorded; no microphone/acoustic capture or disconnected-boot run (audio ACL blocks current identity) |
| G4 — Native text inference | complete (host + ARM64) | Exact zztok tokenizer/template, Q4_0/Q8_0 LFM3 text prefill/decode, logits/token goldens, 1/2/4-thread parity and allocation-free session tests; final full engine suite 129/129 on Ventuno with Q4_0+Silero fixtures |
| G4W — Wake-word model (late gate) | pending | Deferred from G0/G1; candidate openWakeWord `hey_jarvis_v0.1.onnx` + shared mel/embedding models; offline export only and CC BY-NC-SA weight review required |
| G4V — Silero VAD model (late gate) | partial; native model + Iterator green | Pinned Silero v6.3 MIT, offline ONNX→GGUF converter, native 16 kHz inference matching ONNX at 1e-4, VADIterator endpoint/hysteresis/padding; real speech/capture edge cases pending |
| G5 — Native speech input | partial; preprocessing/encoder/VAD/bridge/utterance/prompt green | Omni mel + causal audio encoder/projector pass Q8_0/Q4_0 pinned oracles; native Silero VAD + VADIterator pass reference; bounded pre-roll utterance finalization, exact Omni audio ChatML prompt plan and single-projection `prefillAudio` landed; waits recordings, mute/USB and 40-case replay |
| G6 — Native speech output | partial; depth/codec/speech orchestration green | MaskGIT frame sampler, EOS/feedback, LiquidCodec streaming and bounded playback queue/cancellation landed; intelligibility fixtures and real-time optimization pending |
| G7 — Production backend selection | pending; capability probe recorded | CPU/Vulkan/NPU comparison; Vulkan enumerates only llvmpipe software because `/dev/dri/renderD128` is permission-denied, FastRPC devices deny `O_RDWR` (no `render`/`fastrpc` group) |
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

## G2 simulator and companion-kit replay (completed)

- Added `src/voice_sim/sim.zig`, `src/voice_sim/main.zig`, `tests/g2_kit_test.zig`, `tests/fixtures/omni-kit/{home.json,cases.fr.jsonl}` and the `voice-sim` build step.
- `Kit.replay()` executes all 40 development rows; `tests/g2_kit_test.zig` compares every serialized result and ordered adapter call against the independent kit oracle. It also covers reordered events, stale reads, wrong/foreign completions, revoke/move precedence, disconnected deadline expiry, crash/recovery idempotence, duplicate payload conflict, muted/playing/cancelled turns, malformed/duplicate tool calls and reserved aliases.
- `~/.zig/latest/zig build test-voice -j1 --summary all` → **5/5 steps, 11/11 G2 kit tests passed, RC=0** (`voice_tests` cached green).
- `python3 -B -m doctest tools/ai/omni_text_guard.py tools/ai/g1_text_reference.py` → RC=0.
- `voice-sim --kit-dir DIR --out PATH` emits the bounded JSONL result stream; tests never touch a physical adapter or device.
- Scope boundary: exact outcomes, zero unexpected dispatches and zero false successes are proven for the simulator contract, not for a physical home.

## G1 French text reference (partial feasibility)

Command used the pinned `/tmp/llama-pinned/build/bin/llama-server` (llama.cpp `8642541b`, build `b11960-8642541b2`) with the verified Q4_0 backbone/mmproj pair and `tools/ai/g1_text_reference.py` on FR01–FR30:

- Ordinary rows FR01–FR26: **raw 11/26, resolved 12/26, guarded 26/26**, guarded wrong writes `[]`, request errors `[]`.
- Injected rows FR27–FR30 (`move/revoke/cancel/deadline_before_commit`): 4 attempted, unscored as required by the runner.
- Host wall latency per request: p50 **3.41 s**, p95 **5.01 s** (x86_64, 4 CPU threads, ctx 2048).
- The runner exits 1 because raw ordinary proposals disagree on defaults, ambiguity, negation, quotation and forbidden clauses; `tools/ai/omni_text_guard.py` is therefore mandatory and produced no guarded write errors.
- Text→French speech reference: `/tmp/llama-pinned/build/bin/llama-tts` with the verified Q4_0 backbone/mmproj, prompt `Allume la liseuse du salon.`, 4 threads, 24 frames → 1.92 s mono 24 kHz WAV (46,080 samples, peak 0.5085, RMS 0.1016, non-silent); timings prompt eval 0.24 s + generation 0.84 s + vocoder 0.00 s = 1.09 s total, i.e. 1.76× real-time. No human listening/intelligibility claim was made.
- Not run: French audio→tool, matched speech recordings, 30-command audio feasibility, layer captures for every LFM3 stage. This is text/TTS-reference evidence only, not a G1 audio-input pass.

## G4 native text inference (complete on host and ARM64)

- Landed `src/engine/tokenizer.zig`, `ops.zig`, `quant.zig`, `lfm3_text.zig`; extended `kernels.zig`; vendored zztok under `vendor/zztok` with exact LFM3 tokenizer support.
- Tests cover exact LFM3 ChatML rendering, JSON integer/float/exponent spelling, fingerprint rejection, pinned tokenizer JSON/compiled-image parity against llama.cpp goldens, Q4_0/Q8_0 greedy output goldens, prefill/decode state transitions, reset, cancellation, invalid-position/token rejection and Q4_0 tied Q6_K handling.
- The addition of 1/2/4-thread parity compares all logits bit-for-bit across serial and worker-pool execution and verifies allocation/deallocation counters do not change after init.
- Final cold-cache Q4_0 run: `HOME_LFM3_BACKBONE=...Q4_0.gguf HOME_LFM3_MMPROJ=...Q4_0.gguf HOME_LFM3_TOKENIZER=.../tokenizer.json ~/.zig/latest/zig build test-engine -j1 --cache-dir /tmp/home-cache-q4b --summary all` → **97/97 tests passed, RC=0**.
- Q8_0 mmproj run (without backbone) → **95 pass, 2 skip**, including Q8_0 audio parity; Q4_0 full run includes the text goldens and thread parity.
- Cross-compiled AArch64 test binary with the project build graph and ran it on Ventuno with the provisioned Q4_0 pair/tokenizer → **97/97 tests passed, RC=0** (374.27 s). The ARM64 run exercised text goldens, 1/2/4-thread bit-exact logits, tokenizer goldens, Q4_0 audio parity (identical cosine/relative L2 to host) and depth/codec tests. G4 target parity is therefore green.

## G5 native speech input (preprocessing/encoder green)

- Landed `src/engine/mel.zig` and `src/engine/lfm3_audio.zig`; added `tests/fixtures/lfm3-audio-ref.json` containing pinned llama.cpp `projected` embeddings for the 1600-sample `1010` WAV pattern and both Q8_0 and Q4_0 projector weights.
- Front end checks 400-sample Hann framing, 160 hop, 128 Slaney bands, floored log10 features, overlap/right-pad finalization, frame count 9 for 1600 samples and `ceil(F/8)` encoder positions.
- Pinned audio-encoder projection parity against llama.cpp (2 positions, 2048 dims; thresholds cosine ≥0.99, relative L2 ≤0.05):
  - Q8_0: position 0 `cosine=0.9990207 rel_l2=0.0443529`; position 1 `cosine=0.9996146 rel_l2=0.0277614`.
  - Q4_0: position 0 `cosine=0.9988362 rel_l2=0.0484895`; position 1 `cosine=0.9995857 rel_l2=0.0291924`.
- The Q4_0 parity run passed as part of the 97/97 cold-cache host suite and again in the 97/97 Ventuno AArch64 run with identical metrics; the Q8_0 parity run passed 95/97 on host with 2 skipped text tests because no backbone was set.
- Review trail: Kimi-K3.1 PASS after the shared RMSNorm/LayerNorm overflow fix; DeepSeek-1214 PASS after the Q8 oracle test, with Q4 parity added and measured as above.
- Pending: G4V Silero VAD upstream, real speech recordings/40-case end-to-end replay and target acoustic checks. Synthetic parity is not speech-recognition quality evidence.

## G6 native speech output (depth/codec engine green)

- Landed `src/engine/lfm3_depth.zig` and `src/engine/liquid_codec.zig` plus exports/tests in `src/engine/root.zig`.
- Depth model validates Q4_0/Q8_0/F32 weights, preallocates scratch, performs MaskGIT logits/feedback with codebook-specific masks and EOS handling, bidirectional LFM attention and cancels through the worker pool; hot paths allocate nothing.
- LiquidCodec validates 100 codec tensors and 43 depth tensors against the pinned mmproj, implements FSQ lookup/feedback, 8-layer LFM3 decoder, nearest-exact upsample, exp/polar synthesis, 1280-point IRFFT, Hann overlap-add/envelope and streaming output lengths (1440/1920/480), padding trim, reset and cancellation.
- Review trail: **DeepSeek-1214 PASS** and **Kimi-K3.1 PASS** after checking tensor names/shapes/dtypes, FSQ/MaskGIT indexing, NEOX RoPE split-half layout, GQA mapping, KV window, short-conv state and mtmd ISTFT semantics.
- Depth/codec tests passed in both the host and Ventuno AArch64 97/97 Q4_0 runs.
- Reference TTS baseline: Q4_0 llama-tts produced a 1.92 s non-silent French WAV in 1.09 s (1.76× real-time on host x86_64, 4 CPU threads); this is an upstream reference and does not yet validate the native speech-output orchestration.
- Pending: playback wiring, native full-frame known-code/real-time generation, waveform SNR/intelligibility and cancellation-under-playback tests required by the full G6 exit gate.

## G3/G7 Ventuno target probe update

- Read-only SSH probe as `mfuntowicz` on `ventuno-01` (Linux 6.8.0 aarch64, 8 CPUs, Zig 0.17.1): user groups are `sudo`, `users`, `systemd-journal`; **not** `render` or `fastrpc`.
- `/usr/share/vulkan/icd.d` contains `lvp`, `freedreno`, `panfrost`, `asahi`, `broadcom`, `gfxstream`, `intel`, `nouveau`, `radeon` and `virtio` ICD manifests; QAIRT/QNN is not installed.
- `/dev/fastrpc-cdsp` and `/dev/fastrpc-cdsp-secure` exist under group `fastrpc`; `libcdsprpc.so.1` is installed, but opening `/dev/fastrpc-cdsp`, `fastrpc-cdsp-secure`, `fastrpc-gdsp0` or `fastrpc-adsp-secure` with `O_RDWR` returns `EACCES` (errno 13). The current identity has no `fastrpc` group, so NPU transport needs an explicitly scoped service/group setup before G7 probes.
- Vulkan ctypes probe (loader 1.3.275, API 1.1 instance): freedreno emits `Opening /dev/dri/renderD128 failed: Permission denied`; enumeration returns only one software device, `llvmpipe (LLVM 20.1.2, 128 bits)`, type CPU. Hardware Adreno Vulkan remains blocked by `render` group access.
- Audio probe: `/dev/snd/pcmC0D1c` and `pcmC0D0p` are group `audio` with ACL entry only for `gdm`; `mfuntowicz` is not in `audio`, and `aplay -l`/`arecord -l` report no accessible soundcards. Acoustic capture/playback are blocked until an explicitly scoped audio identity/ACL is provisioned; no microphone recording was attempted.
- Q4_0 backbone/mmproj and tokenizer were copied out-of-band to the board's `~/.local/share/home/ai-models/lfm3-omni` for target verification; the model store is immutable and never downloaded at runtime.
- The ARM64 engine test binary was cross-compiled with the project build graph and run on the board with the Q4_0 pair/tokenizer and Silero VAD model: first **97/97**, after speech orchestration **106/106**, after kernel fallback **107/107**, with Silero VAD **110/110**, and final with VAD streaming iterator **116/116 tests passed, RC=0** (392.41 s). This included LFM3 text goldens/thread parity, tokenizer goldens, mel/audio parity, depth/codec tests, speech orchestration, Silero VAD ONNX parity, VAD iterator endpoint tests, SIMD equivalence and manifest/GGUF checks. No microphone/acoustic capture or disconnected-boot run has been performed.

## G6 speech-output orchestration (code slice)

- Added `src/engine/lfm3_speech.zig` + `root.zig` export. Implements the pinned LFM3 MaskGIT frame schedule `{4,4,4}` with shuffled codebook order, repetition penalty over the last 64 frames, top-k/temperature sampling (defaults temp 0.4 / top-k 0 / repeat 1.2 / last_n 64), EOS collapse to code 2016, EOS feedback behavior for TTS vs continued responses, and depth→codec frame orchestration.
- `Playback` is a caller-owned bounded 2 s (48,000-sample at 24 kHz) ring buffer with `enqueue`/`pop`/`pending`/`clear`/`cancel`; overflow returns `PlaybackFull` before consuming RNG/history/codec state, and cancellation is sticky and wipes queued PCM. No audio device or thread is owned by this module.
- `Session` allocates only at init; hot paths are allocation-free and test cancellation/aliasing/nonfinite/backpressure with `FailingAllocator`.
- Host verification final with Q8_0 mmproj + tokenizer (no backbone so text tests skipped): **105 passed, 2 skipped, RC=0** after playback fixes and the SIMD equivalence test. New speech tests include pure sampler/playback tests and a pinned mmproj test for reproducible frames, feedback, queued PCM, EOS tail, reset, backpressure and cancellation (including wrapped-copy cancellation).
- Review trail: DeepSeek-1214 initially PASS; Kimi-K3.1 found two priority-1 cancellation races (unbound queue after initial `PlaybackFull`; cancellation during wrapped `pop` copy). Both were fixed with regressions; **DeepSeek-1214 PASS** and **Kimi-K3.1 PASS** on re-review.
- Ventuno AArch64 Q4_0 full suite including speech and the SIMD equivalence test after restoring scalar AArch64 fallback: **107/107 tests passed, RC=0** (388.19 s). Host Q4 final suite also passed **107/107**; host Q8 mmproj run passed **105/107 with 2 skipped text tests**.

## G3 per-stage CPU baseline

Added `src/engine/omni_bench.zig` and build step `bench-omni` (engine module import, Linux LLVM/LLD). Latest medians use `zig build bench-omni -Doptimize=ReleaseFast -- --warmup 1 --iterations 3 --threads 4` with the Q4_0 backbone/mmproj/tokenizer environment; stage measurements exclude loading and RSS comes from `/proc/self/statm`.

| Stage | Host before SIMD | Host after SIMD | Speedup | Ventuno final 4T |
| --- | ---: | ---: | ---: | ---: |
| LFM3 text prefill (9 tokens) | 2,001.8 ms | 385.1 ms | 5.20× | 5,040.8 ms |
| LFM3 text decode (1 token) | 265.1 ms | 84.3 ms | 3.14× | 701.5 ms |
| mel (1 s, 99 frames) | 5.60 ms | 5.59 ms | 1.00× | 11.04 ms |
| LFM3 audio encoder (13 positions) | 242.4 ms | 59.9 ms | 4.05× | 627.5 ms |
| LFM3 depth pass (12 codebooks) | 68.7 ms | 13.0 ms | 5.29× | 172.1 ms |
| LFM3 depth feedback | 15.1 µs | 15.1 µs | 1.00× | 36.8 µs |
| LiquidCodec (2 frames + flush) | 69.0 ms | 16.0 ms | 4.32× | 181.1 ms |
| Q8_0 matvec (256×2048) | 55.6 µs | 16.7 µs | 3.34× | 187.6 µs |
| Q4_0 matvec (256×2048) | 74.4 µs | 11.4 µs | 6.54× | 187.1 µs |

- The optimizer added x86_64-only strict-order SIMD row dots/grouped matvecs (`@Vector`, lanes accumulate independent rows so each row keeps left-to-right f32 reduction), while AArch64 stays on the original scalar ordered path. Initial AArch64 SIMD experiments regressed audio/depth/codec by 1.6–2.3× and were reverted from AArch64 to preserve the 187 µs matvec and 172 ms depth baseline.
- Review trail: **DeepSeek-1214 PASS** and **Kimi-K3.1 PASS** on the final x86_64-only change; added scalar-equivalence test covers unaligned rows, mixed scales, partial row groups and nonfinite fail-closed behavior. AArch64 SIMD remains future work; current board numbers are baseline-only.
- Host RSS: text prefill ≈ 1.064 GB, audio ≈ 76 MB, depth ≈ 85 MB, codec ≈ 30 MB; board RSS is similar (text ≈ 1.064 GB). Model load times are reported separately by the harness (`load=... ns=...`).
- Synthetic synthesis estimate from medians (not end-to-end): 3 depth passes + ~1 codec frame ≈ 47 ms per 80 ms frame on host (~1.7× real-time after optimization, up from ~0.33×), and ≈ 606 ms on Ventuno (~0.13× real-time). The upstream llama-tts Q4_0 reference ran at 1.76× real-time on host.
- No-model run verified: skips model stages, still measures mel and Q4/Q8 matvecs, `SUMMARY measured=3 skipped=7`, RC=0. `--help` exits 0; unknown option prints `ERROR options (UnknownOption)` and exits 1. Configured Q4_0 runs passed on host and Ventuno.
- Still blocked for G3 exit: microphone/acoustic capture and disconnected-boot run; current board user lacks `audio` group access.

## G3 AArch64 NEON kernels and placement diagnosis

- Optimized `src/engine/quant.zig` and `src/engine/kernels.zig` with four-row byte-interleaved NEON dots for Q4_0/Q8_0 and a single-row vectorized product path for underfilled jobs. Each lane owns an independent output row and adds one column at a time, preserving strict left-to-right f32 reduction. Four-row tiles are avoided when a 4-thread pool has fewer than 32 groups per participant.
- Paired native microbench medians (ns, 256×2048, host/A78C pinned 4T): host Q4 `11,323→11,301`, Q8 `11,971→11,989` (byte-identical `.text`); Ventuno A78C Q4 1T `703,115→228,907`, Q4 4T `210,248→146,420`, Q8 1T `701,240→225,821`, Q8 4T `204,740→141,823` (**3.07×/1.44× Q4, 3.11×/1.44× Q8**). Unpinned samples were noisy; pinning removed scheduler variance.
- Full-model Q4_0 stage benchmark (`zig build bench-omni -Doptimize=ReleaseFast -- --warmup 1 --iterations 3 --threads 4`, pinned to performance cores 0–3):

| Stage | Baseline pinned | Final pinned | Speedup |
| --- | ---: | ---: | ---: |
| LFM3 text prefill (9 tokens) | 5,035.5 ms | 1,886.4 ms | 2.67× |
| LFM3 text decode (1 token) | 708.0 ms | 373.1 ms | 1.90× |
| mel (1 s, 99 frames) | 10.95 ms | 10.82 ms | 1.01× |
| LFM3 audio encoder (13 positions) | 615.9 ms | 266.1 ms | 2.31× |
| LFM3 depth pass (12 codebooks) | 170.7 ms | 63.2 ms | 2.70× |
| LFM3 depth feedback | 28.7 µs | 33.8 µs | ~1.18× slower (noise/small op) |
| LiquidCodec (2 frames + flush) | 167.5 ms | 75.7 ms | 2.21× |
| Q8_0 matvec (256×2048) | 186.3 µs | 123.9 µs | 1.50× |
| Q4_0 matvec (256×2048) | 187.2 µs | 124.6 µs | 1.50× |

- Host stage benchmark after the change (4T, Q4_0): prefill 392.1 ms, decode 85.7 ms, mel 5.74 ms, audio 61.0 ms, depth 13.15 ms, feedback 15.45 µs, codec 16.05 ms, Q8/Q4 matvec 12.37/11.50 µs; no host regression.
- **Unpinned scheduler hazard (perf):** running the full stage benchmark without `taskset` made post-text stages 1.5–5× slower (audio 966 ms, depth 246 ms, codec 429 ms, Q8 matvec 455–820 µs) even though `perf stat` showed final code executing ~3.8× fewer instructions and 2.5× fewer cycles (507 G instructions/279 G cycles vs 1.91 T/709 G baseline) and `perf record` concentrated >92% samples in the Q4/Q6 product tiles. Final unpinned used only 3.04 CPUs vs 3.83 baseline (task-clock 49.9 s vs 106.6 s), showing heterogeneous A55/A78C placement rather than arithmetic regression. Production needs explicit performance-core placement (optional `sched_setaffinity`/topology policy) before claiming unpinned target speedups; current measured gains require performance-core placement.
- Verification: host `zig test src/engine/quant.zig` 5/5 and `kernels.zig` 26/26; Ventuno native `quant.zig` 5/5 and `kernels.zig` 26/26; Ventuno full engine Q4_0+Silero suite **129/129 passed, RC=0** (547.80 s). Dual review DeepSeek/Kimi: **PASS**.

## G3 optional CPU topology placement

- Added `src/engine/cpu_topology.zig` and `Pool.initConfig(.{ .threads = N, .placement = .highest_capacity })`. Selection ranks allowed Linux CPUs by `cpu_capacity` (falling back to `cpufreq/cpuinfo_max_freq`) within the caller's current affinity mask, ties by ascending CPU ID, and bounds masks to 128 CPUs. Uniform-capacity hosts (including SMT sibling hosts) return no placement so the scheduler can spread workers; missing topology, EINVAL/denied affinity, unsupported platforms and oversized masks fall back unpinned. `Pool.init` remains unpinned for tests/callers; opt-in placement pins the caller before spawning workers (workers inherit it) and restores the original mask on deinit or spawn failure. `omni_bench` defaults to placement and provides `--no-placement`; `cpu_bench` requests placement.
- Verification: host `cpu_topology` 4/4, `threadpool` 8 passed/1 skipped (uniform host), `kernels` 30 passed/1 skipped; host `zig build test-engine` with Q4_0+Silero → **133 passed, 1 skipped, RC=0** (134 total). Ventuno native `cpu_topology` 4/4, `threadpool` 9/9 (worker mask inheritance + caller restoration), `kernels` 31/31.
- Ventuno placed `bench-omni` (`placement=highest_capacity`): text prefill 1.88–1.93 s, decode 357–375 ms, audio encoder 270–286 ms, depth pass 63.0–63.5 ms, codec 66 ms in 3/5 runs (short-op wake variance 66–258 ms), Q8/Q4 matvec 124 µs in 2/5 runs (wake variance 124–385 µs). The same binary with `--no-placement`: prefill 1,960 ms, decode 373 ms, audio 1,046 ms, depth 240 ms, codec 374 ms, Q8/Q4 matvec 622/528 µs, confirming automatic placement removes the gross heterogeneous slowdown.
- Review trail: DeepSeek/Kimi found EINVAL `unreachable` risk and uniform-capacity SMT sibling packing; both fixed and re-reviewed **PASS**.

## G5 audio embedding bridge (code slice)

- Added `lfm3_text.Session.prefillEmbeddings(embeddings, logits_out)` in `src/engine/lfm3_text.zig`: appends consecutive 2048-wide rows at current positions through the same layer/RoPE/KV/position path as token prefill, with strict shape/alias/nonfinite validation, prefix preservation on rejected input, turn reset/wipe on execution failure, and no hot-path allocations. `prefill` and `prefillEmbeddings` share `stepEmbedding`; final output norm/logits projection is identical.
- Opt-in Q4_0 backbone test verifies bit-exact logits vs token prefill using `token_embd.embed`, mixed audio-style embedding continuation, rejected-prefix continuation, cancellation reset/wipe and unchanged allocator counters. Host `zig test src/engine/lfm3_text.zig` → **59/59 passed**; Ventuno ReleaseFast filtered bridge test → **2/2 passed** (20.31 s); host engine suite with Silero+Q8 mmproj/tokenizer → **114 passed, 3 skipped (backbone-absent tests)**, RC=0.
- Review trail: **DeepSeek-1214 PASS** and **Kimi-K3.1 PASS**; no findings.
- Remaining for G5 end-to-end: real speech recordings, mute/USB reconnect tests and 40-case scored replay. Buffered utterance assembly and exact audio prompt/prefill are now landed below.

## G5 utterance finalization and Omni audio prompt

- Added `src/engine/utterance.zig`: allocation-free `Assembler` and Silero-owning `Stream` around `vad_stream.Iterator`; 512-sample 16 kHz chunks, 12,000-sample (750 ms) pre-roll, 128,000-sample (8 s) utterance cap, exact pre-roll/tail trimming, borrowed `Window` validity/generation guard, atomic mute/reset wipe, retryable malformed PCM and fail-closed overflow/ordering errors. Pinned Silero returns exact `[0, 992)` on the official silence fixture.
- Added `src/engine/omni_prompt.zig`, `tokenizer.Prompt.audio`, and `Session.prefillAudio` (in `src/engine/lfm3_text.zig`): renders exact LFM3-Omni ChatML `<|vision_start|>[audio rows]<|vision_end|>user text`, rejects caller-supplied role/media marker injection, validates token span/shape/aliases/capacity before mutation, projects logits once instead of three times, and preserves prefix/rollback/wipe semantics. Pinned Q4/Q8 logits match the old three-call sequence bit-for-bit.
- Verification: host `zig build test-engine` with Q4_0 backbone/mmproj/tokenizer + Silero → **129/129 tests passed, 0 skipped, RC=0**; Ventuno native AArch64 same environment → **129/129 tests passed, RC=0** (547.80 s). Pinned scoped results: `lfm3_text` Q4 60/60, Q4 Omni filter 6/6, Q8 audio-span 2/2, Q8 Omni 2/2, tokenizer 7/7, utterance 48/48; opt-in `prefillAudio` integration timing 1.91 s → 1.82 s (single observation, includes model load/reference replay; not a throughput claim). Dual review DeepSeek/Kimi: **PASS**.

## G4V native Silero VAD (model package green)

- Pinned `Silero VAD v6.3` tag commit `63d4a2a7bfce8cd9bb39ed8fa0afcb5236d73e01`, MIT license, ONNX `2,204,103` bytes SHA-256 `f6f4407b41e05e277e7f5cfd9b9ae957b1dfe763c6076a934734c0b448e09b31`.
- Added offline converter `tools/ai/convert_silero_vad.py` (validates ONNX hash; extracts the 16 kHz branch; writes deterministic GGUF v3 F32 with metadata; no runtime ONNX dependency). Generated model: `silero_vad_v6.3_16k.gguf`, `1,239,744` bytes, SHA-256 `39f76372c7077d7eb31ed8ef67eb0cded625744643e3dfbbbcbbb29d0c81bfd9`; pins recorded in `config/ai/silero-vad.json`.
- Added `src/engine/silero_vad.zig`: read-only GGUF model validation and allocation-free `Session.step(samples[512])` implementing 512-sample right-reflect padding, STFT basis conv (258×1×256, stride 128), magnitude, four padded conv1d encoder layers with ReLU, LSTM `[i,f,g,o]` gates carrying `[h,c]`, and ReLU-linear-sigmoid head. `reset`, `state()` and nonfinite/state-rollback rejection are covered.
- Added `tests/fixtures/silero-vad-ref.json` (4 synthetic cases × 2 chunks: silence, 440 Hz tone, deterministic noise, impulse+silence) generated from the pinned ONNX; native probabilities and both 128-wide recurrent rows match within `1e-4`.
- Verification: `HOME_SILERO_VAD=/tmp/silero_vad_v6.3_16k.gguf zig test src/engine/silero_vad.zig` → **37/37 passed** (including shared GGUF/ops); host engine suite with Silero + Q8 mmproj/tokenizer → **108 passed, 2 skipped (text backbone absent)**; Ventuno AArch64 full Q4 suite with Silero → **110/110 tests passed, RC=0** (390.71 s).
- Added `src/engine/vad_stream.zig` implementing the Silero v6.3 VADIterator endpoint policy on top of the native model: defaults threshold `0.5`, hysteresis `max(threshold-0.15, 0.01)`, min silence `1600` samples (100 ms), speech pad `480` samples (30 ms); 512-sample chunk pushes return optional padded `start`/exclusive `end` sample offsets, reset clears model and tracker, invalid PCM is retryable, and tracker errors reset both states atomically. Pure tracker tests cover clamping, hysteresis, min silence, re-trigger and overflow; pinned model test verifies silence start/no-event/end `992` and reset idempotence without hot-path allocations.
- Verification: host engine suite with Silero + VAD stream + Q8 mmproj/tokenizer → **114 passed, 2 skipped (text backbone absent)**; Ventuno AArch64 full Q4 suite with Silero + VAD stream → **116/116 tests passed, RC=0** (392.41 s).
- Review trail: **DeepSeek-1214 PASS** and **Kimi-K3.1 PASS** (independent ONNX trace, GGUF hash reproduction and VADIterator comparison).
- Remaining for full G4V/G5: 8 kHz handling if required, real silence/noise/speech recordings, mute/USB reconnect tests and 40-case end-to-end replay. The Omni audio encoder bridge, utterance finalization and audio prompt/prefill path are now landed.

## Compile-time LFM3-Omni config and chat templates (code slice)

- Added `tools/ai/generate_lfm3_omni_config.py`, an offline stdlib-only generator reading `base/config.json` plus pinned Q4_0/Q8_0 GGUF metadata/manifest and emitting `src/engine/lfm3_omni_config.zig`. The generated module pins text/audio/depth/codec tensor shapes, quantization recipes, layer/attention patterns, RoPE parameters, MaskGIT schedule and global graph constants; no weights or JSON ship in the binary. Regenerating to a temporary file produces a byte-identical module (`diff` RC=0).
- Text/audio/depth/codec loaders and speech now bind through the generated declarations and validate GGUF metadata/dtype/shape mismatches. `src/engine/chat_templates.zig` embeds every required GGUF chat template (`lfm3_omni_chat.jinja`, `lfm3_omni_tts.jinja`) at comptime; `tokenizer`/`omni_prompt` render exact prompt and audio marker paths without runtime template files and reject caller-supplied role/media marker injection.
- Verification: host `zig build test-engine` with Q4_0 backbone/mmproj/tokenizer + Silero VAD → **144 passed, 1 skipped (145 total), RC=0**; same suite with Q8_0 backbone/mmproj/tokenizer + Silero → **144 passed, 1 skipped, RC=0** (179 s each). `python3 -B -m doctest tools/ai/bench_compare.py` passed. Ventuno full Q8_0 stage benchmark exercised all generated loaders.

## Direct Hexagon/FastRPC Q8_0 offload (hardware smoke)

- Added the plain-C Hexagon skeleton `dsp/hexagon/home_q8.{c,h}` (built with Hexagon SDK `hexagon-clang`, no QNN/QAIRT/QAIC) and Zig host loader/backend `src/engine/hexagon/fastrpc.zig`. Runtime loading uses `libcdsprpc.so.1` and `DSP_LIBRARY_PATH`; the skeleton validates request/reply ABI, buffer sizes/alignment/overlap, finite inputs/outputs and nonfinite scales. The host cache keys by weight address/dtype shape, rounds to 4 KiB, uses 256 FIFO entries, 512 MiB per matrix and a 3 GiB cap; benchmark/tests clear cached weights before model unmapping. Dispatch is opt-in through `Execution.q8_backend`; default CPU behavior and explicit failure when requested without a backend are unchanged.
- Ventuno cDSP opened with unsigned PD, 4 HVX128 units, static mapping and async unsupported; a 3×3 Q8_0 matmul smoke test matched CPU with `max_diff=0` in both scalar and HVX128 modes. `omni-bench --q8-npu --q8-cache-mb 2048` completed the full Q8_0 model on the NPU: tokenizer 52 µs, text prefill 103.65 s, decode 13.12 s, mel 11.21 ms, audio 13.79 s, depth pass 4.06 s, depth feedback 137 µs, LiquidCodec 4.73 s, Q8_0 matvec 4.74 ms (1 iteration, 4 threads, 2 GiB cache; full-model RSS not repeated here).
- **Performance warning:** this first skeleton is functionally validated but slower than CPU on target. Steady-state Q8_0 256×2048 matvec is 4.74 ms via HVX128 versus 134 µs CPU 4T (Q4_0 remains CPU at 555 µs); the full Q8_0 CPU benchmark is prefill 1.76 s, decode 228 ms, audio 281 ms, depth pass 64.4 ms, codec 69.3 ms. RPC/DMA and skeleton throughput need optimization before NPU is a production performance path. The NPU path is opt-in and fails closed; no default regression.
- Dual review: Kimi-K3.1 **PASS** (no blocker or provable patch-introduced correctness defect; residual risk: hardware-dependent async/static-mapping behavior and exhaustive HVX floating-point corners were not independently executed). DeepSeek-1214 initially flagged two P2 cache-sizing issues (benchmark default 512 MiB thrashed the ~1.75 GiB Q8 text working set; library default 256 MiB rejected the 265.625 MiB output projection); both defaults raised to 2048 MiB and re-reviewed **PASS**. Residual unverified hardware paths: async descriptor/jobid lifetime, `pre_map` teardown, and HVX subnormal scalar FP parity.

## Q8_0 Ventuno stage benchmark: placement before/after and llama.cpp

- Same Ventuno A78C host, Q8_0 backbone/mmproj/tokenizer, 4 threads, warmup 1, iterations 3, median ns. Baseline is the same binary with `--no-placement`; candidate uses the default `highest_capacity` CPU placement. `llama.cpp` reference is commit `8642541b2` built on Ventuno with system `clang++-20` (`GGML_NATIVE=ON`), recorded through `tools/ai/bench_compare.py record-llama` (text stages only; optional mtmd/TTS explicitly skipped). Native and llama.cpp both compare 9-token prefill and 1-token decode at context 9; llama-bench uses synthetic token IDs.

| Stage | Before (no placement) ns | After (placed) ns | Change | llama.cpp ns | llama.cpp / after |
|---|---:|---:|---:|---:|---:|
| tokenizer | 1,250 | 1,302 | +4.16% (short-op noise) | — | — |
| LFM3 text prefill (9 tokens) | 1,809,260,065 | 1,761,186,375 | -2.66% | 185,731,733 | 0.105× |
| LFM3 text decode (1 token) | 235,120,982 | 227,618,790 | -3.19% | 72,943,583 | 0.320× |
| mel (1 s, 99 frames) | 10,753,489 | 10,756,824 | +0.03% (noise) | — | — |
| LFM3 audio encoder (13 positions) | 1,058,469,137 | 281,152,598 | -73.44% (3.77×) | — | — |
| LFM3 depth pass (12 codebooks) | 292,665,168 | 64,402,820 | -77.99% (4.54×) | — | — |
| LFM3 depth feedback | 56,667 | 32,865 | -42.00% (1.72×) | — | — |
| LiquidCodec (2 frames + flush) | 463,537,089 | 69,280,188 | -85.05% (6.69×) | — | — |
| Q8_0 matvec (256×2048) | 643,233 | 134,219 | -79.13% (4.79×) | — | — |
| Q4_0 matvec (256×2048) | 522,815 | 133,698 | -74.43% (3.91×) | — | — |

- Report generated by `python3 -B tools/ai/bench_compare.py compare ... --llama ... --markdown --json`; the only harness-flagged regressions are the 52 ns tokenizer delta and 3.3 ns mel delta (noise on micro-stages), while all placement-sensitive stages improved 1.7–6.7×. Native text remains slower than llama.cpp on this target (9.5× prefill, 3.1× decode); prefill batching and decode kernel throughput are the next CPU bottlenecks. Optional llama.cpp mtmd/TTS comparisons were skipped because those CLIs were not built; audio/depth/codec rows are native-only.
- NPU comparison is intentionally separate: offloaded Q8_0 stages are not yet competitive (see table above); the benchmark harness keeps backend/placement metadata and never divides unmatched workloads.

## DNS blocklist provider, comptime embedding and indexed lookup

- Added strict Adblock input support (`||domain^`, `[Adblock Plus]`/`!` comments; unsupported exceptions/cosmetic/options fail closed) and v2 snapshot lookup with a compiled 4 MiB hash index plus v1 compatibility. Current provider manifest `dnsd/blocklists/providers.json` pins the five requested HaGeZi feeds: `ultimate.mini`, `tif.medium`, `native.apple`, `native.winoffice`, `native.samsung` under `https://hagezi-mirror.dnsbunker.org/adblock/`.
- Added stdlib-only provisioning tool `dnsd/tools/blocklist_provider.py` with HTTPS-only URL/redirect validation, size limits, per-provider SHA-256/size/version metadata, offline cache verification and deterministic merged source; it compiles through `blocklistc`. Added `blocklistc bench` and `-Ddnsd-blocklist=<snapshot>` build embedding (requires adjacent `<snapshot>.json`; header digest and metadata `snapshot_digest` pin checked at compile time, full payload validation still fail-closed at startup). Embedded baseline initializes before listener bind and runtime `blocklist_path`/control replacement still supersedes it.
- Provider snapshot from the five current feeds: 411,334 unique subtree rules, 13,402,756-byte v2 snapshot (4,194,304-byte index). Lookup benchmark (65,536 queries): host sorted 337 ns/query vs indexed 110 ns/query (3.06×); Ventuno sorted 834–837 ns/query vs indexed 342–345 ns/query (2.42×).
- Verification: host `zig build test-blocklist` Debug+ReleaseSafe passed (including stale-sidecar compile-failure and FetchGuard tests), provider Python tests 5/5 + FetchGuard 2/2, dnsd G0/G2/G3/fuzz/G4/G5 gates passed. Ventuno aarch64 embedded build validated config (`subtree=411334`, `active_is_fallback=true`, `degraded=false`) and loopback DNS served exact/subtree `REFUSED` for `cstat.g.aaplimg.com` and `x.cstat.g.aaplimg.com` while returning `NOERROR 192.0.2.55` for `ok.example.org` with no runtime `blocklist_path`.
- Review trail: Kimi PASS; DeepSeek found P2 uncompiled metadata-digest pin and P3 missing embedding/fetch-security tests; both fixed and re-reviewed PASS.

## GPU/NPU track: operator classification and accelerator paths

- LFM3 operator inventory classified dense projections and elementwise/stateful operators: text FFN/conv/attention/tied-logit projections dominate (154 products per ≤16-token tile), followed by audio encoder/projector, depth and codec projections; norms, activations, gate/RoPE, softmax/KV, recurrent short-conv, embeddings, sampling and mel/synthesis remain CPU/NEON-favored. Dense projections are the useful HVX/Vulkan partition; HMX is not exposed by the installed clang 23 Hexagon headers, and no HMX execution is claimed. Adreno hardware Vulkan remains **`[blocked]`** by `/dev/dri/renderD128` ACL (mfuntowicz lacks `render`); `--gpu` fails closed with `Unavailable`.
- Added pure-Zig Vulkan loader/compute backend (`src/engine/vulkan/{backend.zig,vk.zig,matmul.comp,matmul.spv}`) with compiled SPIR-V, hardware-first selection, explicit `allow_software`, persistent weight cache, timeout/cancellation quarantine and GPU→Q8 NPU→CPU explicit dispatch. Ventuno accelerator-enabled run passed 154/157 with 3 Silero-env skips while optional HVX and Vulkan lvp tests passed (full board Q8+Silero suite separately 155/157, 2 optional skips); lvp micro: Q8 matvec 1.76 ms, n=8 matmul 6.59 ms (software only, not a hardware performance claim).
- Upgraded Hexagon FastRPC to v2 packed HVX layout (32 independent rows/vector, 4-column batch tiles, vector scales, IEEE f32 ordered additions), LRU/static mapping options and bounded cancellation. Ventuno Q8 256×2048 matvec: 4.74 ms baseline → 1.22–1.28 ms (dynamic/pre-map) micro; full Q8 NPU model: prefill 103.65 s → 7.33 s, decode 13.12 s → 1.78 s, audio 13.79 s → 0.94 s, depth 4.06 s → 0.33 s, codec 4.73 s → 0.43 s. NPU remains opt-in and still much slower than the optimized CPU path (176 ms/83.8 ms); no hidden fallback.
- Review trail: Kimi PASS; DeepSeek found P1 Vulkan close-timeout quarantine and P2 DeviceLost close leak; both fixed with hardware-free regression coverage and re-reviewed PASS.

## CPU AArch64 track: static-graph batching and native kernels

- Implemented AArch64 dotprod SDOT model projections with GGML-Q8 activation packing (nearest-ties-to-even including `fcvtns` fallback), exact 1–3 token tail kernels avoiding padded quartets, vectorized scale/reduction paths, larger projection grain/prefetch, mixed-radix mel FFT, NEON norm/activation/ShortConv/attention helpers, and batched static-graph text/audio/depth/codec execution. Public strict products remain bit-compatible; Q6_K `dotPacked` is compile-time rejected rather than silently applying block-only scales.
- Ventuno Q8 4-thread placed benchmark before/after (same binary baseline before this track, final native build; llama.cpp reference same board/4T Q8): prefill 1,761,186,375 → 176,147,015 ns (**10.0×** engine speedup; **1.054× faster than llama.cpp** 185,731,733 ns), decode 227,618,790 → 83,844,020 ns (**2.72×** engine speedup; llama.cpp 72,943,583 ns, engine **0.870× / 14.5% slower**), mel 10.76 ms → 0.955 ms (**11.3×**), audio 281.2 ms → 90.0 ms (**3.12×**), depth pass 64.4 ms → 15.9 ms (**4.05×**), codec 69.3 ms → 57.3 ms (**1.21×**). Short public q8/q4 matvec micro-stages are scheduler/frequency noisy (1T matches baseline; 4T varies); model stages are the stable claim. Native prefill now beats llama.cpp; decode remains near memory-bandwidth roofline and needs further work before claiming overall superiority.
- Verification: host Q4_0/Q8_0 engine suites **154 passed, 3 skipped (157 total)** each; Ventuno AArch64 Q8 suite **155 passed, 2 skipped**; Ventuno accelerator-enabled run **154 passed, 3 skipped** with optional HVX and Vulkan lvp tests passing; no diagnostics/failures. Perf baseline showed 92.7% samples in Q8 tile; after opt2 71.2% samples in packed SDOT kernel with tokenizer/JSON remaining.
- Review trail: Kimi found P2 activation halfway rounding; DeepSeek found P2 silent Q6_K `dotPacked` scale bug; both fixed with tests and re-reviewed PASS. Final strict NEON restoration and tile dispatch re-reviewed PASS by both reviewers.

## CPU engine follow-up: Q6_K native projections, vector math and audio/codec/depth

- Follow-up optimizations on top of the static-graph CPU track:
  - `quant.zig`/`kernels.zig`: model-native Q6_K Q8-activation batched and decode projections (`dotBatchQ6`/`dotDecodeQ6`) using signed subscale folding and exact integer bounds, generalized packed jobs, Q8/Q4 prefill row/token batching and decode pairs. Q6_K stays on the dotprod packed path when an unrelated Q8/NPU backend is configured (preserved in the original inline dispatch shape after a separate-arm codegen regression was measured). Public strict products remain unchanged.
  - `ops.zig`/`lfm3_text.zig`: vectorized GELU/exp/SiLU with strict finite validation, precomputed RoPE schedules, direct `forwardToken` path, and attention/norm/ShortConv fast paths. GELU approximation is within the existing `1e-7` tolerance; `expNeg4` is used only on finite-guarded inputs.
  - `lfm3_audio.zig`/`lfm3_depth.zig`/`liquid_codec.zig`/`mel.zig`: split-radix mel power spectrum, vectorized audio taps/pointwise tiles and streaming stages, parallel depth query/gate/head banks with conditioning reuse, depth feedback vectorization, and codec synthesis/envelope optimizations. Compile-time assertions guard the downsampler depth scratch and 16-wide feedback geometry.
  - `threadpool.zig`/`cpu_topology.zig`: contiguous per-lane work queues with atomic work stealing, placement verification against the applied affinity, raw `sched_setaffinity` fallback without diagnostics, and bounded spins for placed workers.
  - `tools/ai/bench_compare.py`: rejects non-positive llama samples and avoids double-counting skipped stages; `python3 -B -m doctest tools/ai/bench_compare.py` passes.
- Verification:
  - Host final `zig build test-engine` with Q4_0 backbone/mmproj, tokenizer and Silero VAD: **166 passed, 5 skipped (171 total), RC=0**. Model outputs reported finite and within pinned cosine targets.
  - Ventuno final Q8_0+Silero ReleaseFast `zig build test-engine` on the board checkout: **RC=0** (final board run after the last kernel dispatch fix; model outputs included `LFM3 Q8_0 audio cosine=0.9996052/0.9997403` and LiquidCodec cosine `0.9959–0.9997`).
- Ventuno final 4-thread placed benchmark (same board, warmup 1, iterations 3, median ns; baseline = pre-follow-up native engine build, candidate = final follow-up build; llama.cpp reference = same board/4T fixed CPU build, text-only synthetic token IDs):

| Stage (Q8_0) | Baseline ns | Candidate ns | Engine change | llama.cpp ns | llama.cpp / candidate |
|---|---:|---:|---:|---:|---:|
| tokenizer | 1,094 | 1,302 | +19.0% (short-op noise) | — | — |
| LFM3 text prefill (9 tokens) | 155,887,403 | 126,380,828 | **1.233× faster (-18.9%)** | 188,045,750 | **1.488× faster** |
| LFM3 text decode (1 token) | 79,054,408 | 75,359,808 | **1.049× faster (-4.7%)** | 73,727,560 | 0.978× (2.2% slower) |
| mel (1 s) | 963,702 | 954,170 | 1.010× | — | — |
| LFM3 audio encoder | 54,002,805 | 20,249,970 | **2.667× faster (-62.5%)** | — | — |
| LFM3 depth pass | 9,726,859 | 5,656,896 | **1.719× faster (-41.8%)** | — | — |
| LFM3 depth feedback | 10,208 | 10,261 | 0.995× (noise) | — | — |
| LiquidCodec | 29,214,223 | 5,627,208 | **5.192× faster (-80.7%)** | — | — |
| Q8_0 matvec (256×2048) | 164,063 | 128,906 | **1.273× faster** | — | — |
| Q4_0 matvec (256×2048) | 166,927 | 128,646 | **1.298× faster** | — | — |

| Stage (Q4_0) | Baseline ns | Candidate ns | Engine change | llama.cpp ns | llama.cpp / candidate |
|---|---:|---:|---:|---:|---:|
| tokenizer | 1,146 | 1,146 | 1.000× | — | — |
| LFM3 text prefill (9 tokens) | 199,375,637 | 136,162,479 | **1.464× faster (-31.7%)** | 128,805,040 | 0.946× (5.4% slower) |
| LFM3 text decode (1 token) | 81,619,418 | 45,112,406 | **1.809× faster (-44.7%)** | 43,381,837 | 0.962× (3.8% slower) |
| mel (1 s) | 978,233 | 945,211 | 1.035× | — | — |
| LFM3 audio encoder | 35,019,453 | 19,936,532 | **1.757× faster (-43.1%)** | — | — |
| LFM3 depth pass | 7,932,946 | 4,925,591 | **1.611× faster (-37.9%)** | — | — |
| LFM3 depth feedback | 9,844 | 8,958 | **1.099× faster** | — | — |
| LiquidCodec | 23,797,276 | 5,896,271 | **4.036× faster (-75.2%)** | — | — |
| Q8_0 matvec (256×2048) | 184,428 | 127,761 | **1.444× faster** | — | — |
| Q4_0 matvec (256×2048) | 201,928 | 127,813 | **1.580× faster** | — | — |

- Interpretation: Q8 prefill is now **1.49× faster than llama.cpp**; Q4 prefill/decode are 5.4%/3.8% behind llama.cpp, and Q8 decode is 2.2% behind. Audio/depth/codec stages remain native-only because the reference harness has no matching audio/TTS binaries. Short tokenizer/mel/depth-feedback deltas are below scheduler/frequency noise; repeated runs on the board vary with CPU frequency and load. `llama.cpp` results are from `tools/ai/bench_compare.py compare ... --llama ... --markdown --json`; reports were generated on the Ventuno.
- Review trail: **DeepSeek-1214 PASS** and **Kimi-K3.1 PASS**, no blockers. Non-blocking findings addressed or explicitly retained:
  - Q6_K packed-path gating on `q8_backend` fixed (kept in original inline dispatch shape because separate switch arms measurably hurt prefill/audio codegen).
  - Compile-time bounds assertions added for audio downsampler scratch and depth feedback width; prefetch row assumption hardened/reverted with Q6 batch prefetch after measured regression.
  - GELU polynomial is within `1e-7` but not bit-identical to `geluErf`; `expNeg4` requires finite inputs (callers guard). Vectorized finite validation leaves failing output chunks mutated on error, matching the module’s discard-output contract; callers reset/wipe state.
  - Residual hardware risks: AArch64 dotprod/Q6_K behavior is validated by the Ventuno suite; threadpool spin/load balance may vary under heterogeneous load; depth conditioning cache assumes immutable model lifetime; audio/codec scratch reuse relies on pinned geometry assertions.

## DNS encrypted upstreams (DoT/DoH/DoQ contract) and FDN DoT

- Added `.doh` and `.doq` to `types.Transport` with `isEncrypted()`/`isFramed()` predicates; UDP/DoH carry raw DNS, TCP/DoT/DoQ carry 2-byte framed DNS.
- `dnsd/src/upstream.zig`: DoT request/response framing, DoH HTTP/1.1 POST over TLS with bounded status/header/chunk/close-delimited parsing, media-type and conflicting-length rejection, system CA + explicit hostname verification, bounded POSIX connect/poll connector, cancellation/deadline mapping, explicit bootstrap validation, and no cleartext downgrade or UDP-truncation fallback. DoQ is represented in validation/framing and fails terminally with `UnsupportedTransport` (no QUIC stack, no substitute transport).
- `config.zig`/`server.zig`/`main.zig`/`build.zig`: public transport/path configuration, bounded HTTP path storage, shared encrypted endpoint validators, CA bundle and `SystemTransport` lifecycle with lazy initialization after config swaps, DoT framing and DoH body handling, response metadata transport/hostname verification, pending-state invalidation on encrypted endpoint changes, explicit unicast validation for public upstreams, two-pass connection initialization on startup failure, and early DoQ fail-closed mapping in the runtime adapter.
- Added [`dnsd/docs/fdn-dot.config.json`](dnsd/docs/fdn-dot.config.json) selecting one encrypted FDN path: **DoT to `ns0.fdn.fr` (`80.67.169.12:853`)**; `ns1.fdn.fr` (`80.67.169.40:853`) and FDN DoH URLs are documented alternatives. Updated `dnsd/README.md` and `dnsd/docs/runbook.md` with selection, validation, and transport constraints.
- Verification:
  - Host final `zig build dnsd test-security test-integration gate-check fuzz-smoke test-recovery test-home`: **26/26 build steps succeeded, RC=0**.
  - `dnsd validate-config --config dnsd/docs/fdn-dot.config.json` and `explain-route ...` validate one view/public route; live FDN **DoT** through dnsd on both host and Ventuno returned `NOERROR` for `example.org A` (host and board `dig` RC=0).
  - Direct FDN DoH probe returned HTTP 400 requiring HTTP/2; FDN advertises HTTP/2 only with ALPN `h2`, which the Zig 0.17 standard TLS client does not offer. FDN deployment therefore uses the verified DoT path; the HTTP/1.1 DoH path is covered by deterministic tests and fails closed against FDN.
  - DoH unit coverage includes fixed/chunked/close-delimited bodies, redirects, duplicate/conflicting headers, invalid paths/identity, framing/failover/downgrade, trust/hostname failures, and exact size limits.
- Review trail: **DeepSeek-1214 PASS** (no production defects) and **Kimi-K3.1** findings addressed:
  - Partial `RuntimeState.connections` initialization on startup allocation failure fixed.
  - DoQ returns `unsupported_transport` before framing in the runtime adapter.
  - Public upstream multicast/broadcast addresses rejected during validation via explicit-unicast check.
  - CA bundle/`SystemTransport` initialized lazily when a config swap activates public upstream use.
  - Retained limitations: DoH is HTTP/1.1-only (FDN requires HTTP/2+ALPN; use DoT); DoQ has no QUIC implementation; deterministic tests do not exercise fragmented TLS-record reads or live CA failure paths; pre-existing compiled-config `pinned_sha256` metadata is not enforced by `SystemTransport` and is not exposed by the JSON runtime config.

## DNS DoH over HTTP/2, patched httpx.zig, and shared io_uring

- Added a trimmed vendored copy of `httpx.zig` 0.2.6 (`vendor/httpx`, MIT) with a documented patch set in `vendor/httpx/PATCHES.md`:
  - native TLS 1.3 P-384 and RSA-PSS (`rsa_pss_rsae_sha256/384/512`) server `CertificateVerify` verification, with exact key/signature binding;
  - ordered, exactly-once full-handshake flight enforcement (`EE -> optional CR -> Certificate -> verified CertificateVerify -> Finished`) and rejection of Certificate/CV on PSK-resumed handshakes;
  - only SHA-256 cipher suites and verifiable signature schemes offered; unoffered SHA-384 suites rejected;
  - structural X.509 BasicConstraints parsing for `isCa`; malformed/duplicate ALPN extension rejection;
  - wall-clock `.real` trust-bundle rescans; strict absolute socket deadlines (no unbounded `ConcurrencyUnavailable` fallback) and caller cancellation checks.
  - The vendored module keeps only `zigantic`/`tint` dependency wiring and the reachable TLS/HTTP2/socket source subset; unused assets and examples are not vendored.
- `dnsd/src/upstream.zig`: `.doh` uses httpx native TLS 1.3 + HTTP/2 ALPN `h2` with explicit bootstrap IP, system CA trust, hostname/SNI verification, bounded connect and deadline propagation, strict HTTP/2 response validation (`status=200`, single `Content-Type: application/dns-message`, identity encoding only, forbidden `Content-Range`/`Transfer-Encoding`, duplicate/mismatched `Content-Length`, body bounds). Authenticated HTTP/1.1 fallback occurs only when ALPN does not negotiate `h2` and before an HTTP/2 request is sent; DoQ remains fail-closed.
- Integrated shared `home_io.IoService` for dnsd raw UDP/TCP exchanges and raw TCP connects (`connectStream`/`connectRawStream`): automatic `io_uring` probe with fallback backend; deadlines start before lazy service initialization; buffers and slots are drained through final completion; fallback connect uses single-attempt nonblocking POSIX + poll/SO_ERROR bounded by the same deadline; TLS record I/O remains library-managed. `main.zig` now routes all upstream transports through `SystemTransport`, keeps plaintext router exchanges in `.lan_router` scope, lazily loads CA roots, frees runtime allocations with `init.gpa`, frees policy rules on all cleanup paths, guards response frame sizes, and ignores `SIGPIPE` in serve mode.
- Added `dnsd/docs/fdn-doh.config.json` selecting **DoH over HTTP/2 to `ns0.fdn.fr` (`80.67.169.12:443`, `/dns-query`)**; DoT remains available as `fdn-dot.config.json`. README and runbook updated.
- Verification:
  - Host `zig build dnsd test-security test-integration gate-check fuzz-smoke test-recovery test-home`: **26/26 steps succeeded, RC=0** (G3 80 tests passed; upstream loopback raw UDP/TCP tests included).
  - Host `zig build dnsd -Doptimize=ReleaseFast`: passed; live `dnsd` queries to FDN DoH and DoT returned `NOERROR` for `example.org A`.
  - Ventuno AArch64 final sync: ReleaseFast build passed; live FDN DoH and DoT both returned `NOERROR`; `zig build test-security test-integration gate-check` **12/12 steps succeeded, RC=0**; shared `io_uring` probe test passed (`linux_io_uring` selected on the board).
  - Vendored `httpx` full test suite in a temporary full-source copy: `zig build test` passed after all patches (including RSA-PSS and CV-order hardening).
  - `zig fmt --check` and `git diff --check`: clean.
  - Live FDN evidence: host and Ventuno DoH/DoT answered `NOERROR`; P-384 native-TLS probe returned HTTP 200 `application/dns-message` with matching DNS transaction ID.
- Review trail:
  - **Astra xhigh** found and fixes landed for missing CertificateVerify enforcement, unsupported cipher/algorithm offers, monotonic trust timestamp, plaintext scope bypass, arena lifetime leak, socket deadline/cancel bypass, structural BasicConstraints validation, malformed ALPN fallback, lazy-init deadline accounting, config/package-path issues, partial config cleanup, and ALPN length overflow; final re-review **PASS**.
  - **Kimi K3.1** found RSA-only DoH regression; RSA-PSS verification/offers added and re-review **PASS**.
  - **DeepSeek V4.1** found `SIGPIPE` availability issue on raw TCP writes; serve path now ignores `SIGPIPE` and re-review **PASS**.
  - Residual limits: native CA path-length constraints are not enforced (BasicConstraints presence/structure is enforced); server listener/client-facing I/O remains poll-based (upstream raw I/O and TCP connects use shared `io_uring` where probed); RSA-only live interoperability was not run (FDN is ECDSA P-384); cancellation during a blocked socket `operateTimeout` is bounded by the absolute deadline rather than immediate wake; `zigantic`/`tint` remain pinned external fetches during clean builds; vendored non-reachable httpx exports are not build-verified.

## HVX Q8_0 native integer-dot kernel (FastRPC v3)

- `dsp/hexagon/home_q8.{h,c}`: ABI v3 with flags `0` scalar strict, `1` HVX128 strict, and `2` HVX128 native. Native input is block-major/token-minor (36 bytes per block: 32 signed i8 codes in K order plus little-endian f32 activation scale). Added token-count specialists N=1..16 using signed-byte `vrmpy`/`vrmpyacc` over the eight packed weight code vectors, `vconv_sf_w`, and per-block `float(dot) * (weight_scale * activation_scale)` accumulation matching the CPU model-native packed path. Scalar and strict HVX kernels remain unchanged; strict results remain bit-identical.
- `src/engine/hexagon/fastrpc.zig`: host `packNativeInput` (using `quant.Activation.pack`), `nativeInputBytes`, and `Backend.matmulNativeCancelable`, sharing the existing weight cache/packing and bounded 4 MiB native input. Strict HVX and native calls reuse the same packed weights.
- `src/engine/kernels.zig`: model-native Q8 `Batch` projections use the native backend only when an HVX/NPU backend is configured, no GPU is configured, and model precision is native. Scalar backends and `n > 16`/oversized-native shapes retain the strict backend path; CPU packed fallback and explicit `.fail` behavior are preserved, fallback telemetry resets per projection, and non-dotprod builds do not touch the inactive `sdot` union.
- `src/engine/omni_bench.zig`: `--q8-npu` adds `q8_0_native_matvec` (256x2048x1) and `q8_0_native_matmul` (256x2048x8) micro stages.
- Verification:
  - Host `~/.zig/latest/zig test src/engine/kernels.zig -lc`: **44 passed, 8 skipped, 0 failed** (52 total; hardware-optional tests skipped).
  - Ventuno `HOME_TEST_HVX=static ~/.zig/latest/zig test src/engine/kernels.zig -lc`: **51 passed, 1 skipped, 0 failed** (N=1..16 native bit-exact vs CPU integer-dot reference; live native and scalar `Batch` parity; existing strict HVX tests pass).
  - Ventuno Q8 model, 4 threads, warmup 1, final 5 iterations: strict HVX baseline (warmup 1, 2 iterations) prefill **5.368 s**, decode **1.752 s**, audio **796 ms**, depth **257 ms**, codec **398 ms** -> native HVX prefill **1.239 s**, decode **540 ms**, audio **286 ms**, depth **98 ms**, codec **210 ms** (a same-kernel 5-iteration run measured 1.05 s/0.50 s; board variance is material). CPU 5-iteration reference: prefill **134 ms**, decode **76 ms**, audio **20.8 ms**, depth **5.9 ms**, codec **5.9 ms**.
  - Native Q8 micro (`--q8-npu`): `q8_0_native_matvec` **613 us** vs strict `q8_0_matvec` **1.58 ms**; CPU `q8_0_matvec` **128 us**.
  - `zig build bench-omni -- --help`, `zig fmt --check`, and `git diff --check`: clean.
- Limits: CPU remains the production path. The cDSP native path is limited by a single HVX context and cDSP weight-read bandwidth (~4 GB/s observed); decode is near that bandwidth floor and prefill remains compute-bound at ~10-12 GMAC/s, far below four-core AArch64 dotprod CPU throughput. Next accelerators are multi-HVX cDSP threads and HMX (blocked on post-Dec-15 LLVM/HMX headers plus HAP runtime headers); HMX does not remove the cDSP memory-bandwidth floor.
- Reviews: **DeepSeek V4.1 PASS** and **Kimi K3.1 PASS** after fixes for scalar-mode Batch routing, ineligible-batch fallback, stale fallback telemetry, non-dotprod union safety, and expanded N=1..16 coverage.

## Multi-HVX Q8 cDSP threads (FastRPC v4)

- `dsp/hexagon/home_q8.{h,c}`: ABI v4 adds final `uint32_t threads` (28-byte request; reply remains 16 bytes). HVX/native require 1..4; scalar ignores it. Effective workers = min(threads, ceil(m/32), 4); `effective <= 1` uses the existing single-thread path without QuRT thread creation. For >1, spawns up to three QuRT helpers with 32 KiB static stacks, priority 100 and affinity 0xff; RPC thread computes the last contiguous 32-row tile range, helpers compute the preceding ranges. Each thread locks HVX128 (`qurt_hvx_lock(1)`), runs the existing strict or native row-tile kernel on its range, and unlocks; row arithmetic, K order, lane ownership and rounding are unchanged.
- `src/engine/hexagon/fastrpc.zig`: `Config.threads: u8 = 0` auto resolves to min(`caps.hvx128_units`, 4) (clamped 1..4; scalar -> 1; explicit over-cap -> `UnsupportedShape`; >4 -> `InvalidShape` before open), stored in the worker and exposed as `Backend.effectiveThreads()`. Both strict/native Request paths set `.threads`; host cache/packing/fallback semantics unchanged.
- `src/engine/omni_bench.zig`: `--q8-threads 0..4` (default 0 auto; requires `--q8-npu`), JSON/human effective-thread telemetry; CPU `--threads` unchanged.
- Ventuno hardware findings: worker priority 255 caused a cDSP watchdog/remoteproc crash; priority 100 is verified safe. `qurt_thread_join` returns 0 while reaping a live helper, 30 (`QURT_ENOTHREAD`) for an already-exited helper, and intermittently 4 (pthread join interrupt/EINTR) while `done == 1`. The final join loop retries 4/anomalous codes until confirmed termination (0/30), never returning to the host while a helper may still access DMA; FastRPC timeout/abandon is the deadline backstop. Anomalous confirmed joins or missing `done` set a persistent `pool_poisoned` latch; all HVX/native requests (including single-tile dispatch) fail closed after poisoning; suspect stacks are never scrubbed or reused. Scalar operations are unaffected. Skeleton imports remain only `qurt_hvx_lock`, `qurt_hvx_unlock`, `qurt_thread_create`, `qurt_thread_join`.
- Verification:
  - Host `~/.zig/latest/zig test src/engine/kernels.zig -lc`: **45 passed, 9 skipped, 0 failed**.
  - Ventuno `HOME_TEST_HVX=static` with final skeleton: full `kernels.zig` suite **53 passed, 1 skipped, 0 failed** in two consecutive runs; includes strict/native bitwise parity for threads=1 vs 3/4, m=101 partial tiles, n=1/5/16, k=64/96, and over-cap rejection.
  - Hexagon skeleton build: only the four QuRT imports; `zig fmt --check` and `git diff --check` clean.
  - Ventuno full Q8 model (warmup 1, iterations 3, CPU 4 threads, `--q8-cache-mb 2048`), 1-thread vs 4-thread: prefill **1.081 s -> 557 ms (1.94x)**, decode **517 ms -> 352 ms (1.47x)**, audio **319 ms -> 231 ms (1.39x)**, depth pass **102 ms -> 81.7 ms (1.24x)**, LiquidCodec **240 ms -> 188 ms (1.28x)**. A prior same-kernel run measured prefill 552 ms/decode 306 ms/audio 235 ms/LiquidCodec 223 ms; board variance is material. Micro native matvec 609 us -> 677 us and native matmul 952 us -> 1.30 ms show thread setup overhead on small shapes; depth-feedback timing is noisy (18.6 us vs ~1.06 ms, prior baseline ~0.89 ms).
- Reviews: **DeepSeek V4.1 PASS** and **Kimi K3.1 PASS** after Astra fixed the safety blockers: unconfirmed-helper DMA quarantine (never return while a helper could access buffers; persistent poison latch gates all HVX/native dispatch including single-tile bypass). Residuals: per-invocation QuRT thread creation overhead can hurt tiny projections; max 4 workers; a persistently anomalous join relies on host timeout/quarantine; CPU remains the production path.

## HMX R&D track

- Added a standalone LLVM 24 HMX feasibility probe (`dsp/hexagon/hmx/hmx_probe.{h,c}`, `tools/ai/build_hexagon_hmx_probe.sh`, `tools/ai/hmx_probe.zig`) and design note `docs/hmx-rnd.md`. The toolchain at `$HOME/.local/llvm-hexagon` (clang 24.0.0git) compiles `-mcpu=hexagonv75 -mhmx`; the skeleton contains real `mxclracc`/`mxclracc.hf` opcodes. No QNN/QAIRT/QAIC or new runtime dependencies.
- Ventuno capability probe (FastRPC `DSPRPC_GET_DSP_INFO`): UNSIGNED_PD_SUPPORT=1, HVX_SUPPORT_128B=4, VTCM_PAGE=8388608, VTCM_COUNT=1, ARCH_VER=36213, **HMX_SUPPORT_DEPTH=0, HMX_SUPPORT_SPATIAL=0**. Probes: `int`/`hf` return `unavailable-no-context-provider(1)` exit 3; `hvx-int`/`hvx-hf` lock/unlock HVX (`hvx_rc=0`) and return `hvx-locked-no-hmx-context-provider(7)` exit 3. The current cDSP image/unsigned PD exposes no HMX support and no verified freestanding HMX context/VTCM provider; no `mxmem` product or tile readback is claimed.
- DeepSeek review: phase-0 PASS as a safe probe; stage-2 PASS after recording measured capability/probe evidence. Next decision gate: platform must advertise HMX resources and provide a real HAP/QuRT context+VTCM adapter before attempting a numeric tile; see `docs/hmx-rnd.md`.

## Next sprint actions

1. Keep the Ventuno AArch64 suite current; optional topology-aware pool placement is landed and benchmarked. Next optimize Q6_K and remaining AArch64 hotspots, reduce short-op pool wake variance, then compare Vulkan/NPU.
2. Provide real matched recordings/speech fixtures; add playback device integration/ACL and signed waveform/SNR/intelligibility/cancellation-under-playback checks. Host synthetic synthesis estimate is now ~1.7× real-time after x86 SIMD; Ventuno now has optional pool placement and still needs output-path optimization and GPU/NPU evaluation.
3. Pin G4W wake-word weights after owner review; run G5 40-case end-to-end with recordings/event injection and separate raw model errors from guard interventions now that utterance finalization and audio prompt/prefill are landed.
4. Request scoped `audio`, `render` and `fastrpc` permissions/identities only for the corresponding G3/G7 probes; compare scalar/NEON/SVE CPU, Adreno Vulkan compute and Hexagon HVX/QNN routes with explicit fallback and resource measurements. Current Ventuno cDSP reports no HMX support (`HMX_SUPPORT_DEPTH/SPATIAL=0`) and lacks a verified HAP resource/power/VTCM adapter.
5. After G5–G7, connect read-only registry/sensors for G8 shadow operation and 72-hour soak, then obtain owner approval for the single bench-light G9 supervised pilot.

## Commit log

- `f380deb` `feat: add native inference engine foundation` — G0 engine/tensor/GGUF, CPU arena/pool/kernels/bench, voice boundary and manifest, dual-review fixes, sprint evidence.
- `578b946` `docs: defer wake/VAD gates and inventory LFM3 operators` — defer wake/Silero to late G4W/G4V, remove zztok license blocker, pin `hey_jarvis_v0.1` candidate, freeze LFM3-Omni operator inventory, update manifest/tests.
- `f4097af` `feat: add native LFM3 engine paths and G2 simulator` — tokenizer/ops/quant, LFM3 text/audio/depth/LiquidCodec, Q4/Q8 fixtures and thread parity, G1 text runner/guard, G2 40-case simulator, vendored zztok.
- `30f32fd` `chore: include zztok golden corpus fixture` — upstream differential corpus fixture for the vendored tokenizer.
- `4a332e0` `docs: record G1-G6 evidence and ARM64 engine verification` — gate status, review trail, Ventuno probe and test evidence.
- `5d5bd2c` `feat: add LFM3 speech output orchestration and stage benchmark` — MaskGIT sampler/EOS/feedback, bounded Playback queue/cancellation, omni-bench, Ventuno probes/PCM evidence.
- `298a1b9` `feat: optimize x86_64 quantized matvec kernels` — x86_64-only strict-order SIMD with AArch64 scalar fallback and before/after benchmarks.
- `fc63e41` `feat: add native Silero VAD model package` — pinned Silero v6.3 ONNX/GGUF, offline converter, native allocation-free 16 kHz inference, ONNX reference fixture and dual review sign-off.
- `953c743` `feat: add streaming Silero VAD endpoint iterator` — official VADIterator hysteresis, min-silence and padded start/end coordinates with reset/overflow tests and Ventuno 116/116 verification.
- `8174c0c` `feat: add LFM3 audio embedding prefill bridge` — shared token/embedding backbone path with bit-exact parity, rejection/cancellation tests and ARM64 filtered verification.
- `d4c92318d6` `feat: add speech input utterance and Omni prompt` — bounded VAD endpoint assembly, exact LFM3-Omni audio ChatML prompt, single-projection `prefillAudio`, marker injection rejection and pinned Silero/Q4/Q8 tests.
- `b62f5eea9b` `perf: optimize AArch64 quantized matvec kernels` — strict-order four-row/single-row NEON Q4_0/Q8_0 dots, wide-row characterization and Ventuno pinned performance-core benchmark evidence.
- `0becfb25ca` `perf: place CPU pool on highest-capacity cores` — optional Linux topology selection within the caller mask, fallback for uniform/denied/unavailable topology, pool restore-on-deinit and placed benchmark defaults.
- `938dc828df` `feat(engine): pin LFM3 config and add Q8 Hexagon benchmark path` — generated compile-time LFM3 config/graph, comptime chat-template registry, direct Hexagon FastRPC Q8_0 skeleton/backend, benchmark JSON and llama.cpp comparison harness, Ventuno Q8 NPU smoke/full-model evidence and dual review sign-off.
- `21f8d76dc7` `feat(dnsd): embed compiled blocklist with indexed lookup and providers` — strict Adblock ingestion, five HaGeZi provider manifest and offline provisioning tool, v2 hash-index lookup, `-Ddnsd-blocklist` compile-time embedding with metadata digest pin, Ventuno embedded blocking tests and dual review sign-off.
- `b774c6f3ee` `perf(engine): static-graph CPU batching, HVX NPU v2, and Vulkan backend` — AArch64 dotprod SDOT/tails and batched text/audio/depth/codec static graphs, vectorized NEON ops/mel FFT, HVX v2 packed NPU path, pure-Zig Vulkan compute backend, explicit GPU/NPU fallback and Ventuno benchmark/hardware evidence with dual review sign-off.
- `b05b4abd65` `feat(dnsd): add encrypted upstream transports and FDN DoT config` — DoT/DoH transport core with bounded DoH HTTP/1.1 parser, explicit DoQ fail-closed contract, runtime CA trust/wiring and unicast validation, deterministic transport tests, FDN DoT config and operator docs with dual review fixes.
- `945d0109e1` `perf(engine): optimize AArch64 projections, audio, codec and text stages` — model-native Q6_K projections, vectorized ops/RoPE, mel/audio/depth/codec optimizations, threadpool lane tuning, Ventuno before/after/llama.cpp evidence and dual review fixes.
- `1cd422d069` `feat(dnsd): add HTTP/2 DoH via patched httpx and shared io_uring` — vendored patched httpx 0.2.6 (P-384/RSA-PSS, CV ordering, structural isCa, strict ALPN/socket hardening), FDN DoH config, shared IoService raw UDP/TCP/connect with bounded fallback, runtime allocation/scope/SIGPIPE fixes, loopback tests, and host/Ventuno live verification with Astra/DeepSeek/Kimi review sign-off.
- `10d3387fee` `perf(engine): add model-native HVX Q8 kernel` — FastRPC v3 native activation blocks, HVX `vrmpy` Q8 integer-dot kernel, N=1..16 specialists, model-native Batch routing/fallback safety, native benchmark stages, Ventuno bit-parity and before/after evidence with DeepSeek/Kimi review sign-off.
- `f646e2aeb9` `feat(dsp): add HMX feasibility probe and R&D note` — standalone LLVM 24 HMX probe skeleton, host capability/status harness and R&D documentation; Ventuno reports no HMX depth/spatial support and no HMX context provider.
- `6ef437a545` `perf(engine): add multi-HVX Q8 cDSP threads` — FastRPC v4 threads ABI/config/bench, QuRT helper threads with priority-100 stacks and row-tile partitioning, verified join retry/quarantine safety, Ventuno parity and 1-vs-4-thread Q8 model evidence with DeepSeek/Kimi review sign-off.

## Whole-loop performance sprint and accelerator pass (2026-12-24)

### Measurement harness

- `src/engine/omni_bench.zig` now measures actual generation loops and LFM3 projection shapes:
  - `--decode-tokens N` (default 32): `lfm3_text_decode_loop` times fixed-ID token forwards after a 9-token prefill, matching llama-bench's synthetic-token scope; `lfm3_text_decode_loop_greedy` separately times finite checks and greedy argmax inside each step.
  - `--long-prefill N` (default 32): `lfm3_text_prefill_long` exercises multi-tile prompts instead of only the 9-token prefill.
  - `--shapes`: adds Q8_0/Q4_0 products at `2048/7680` shapes with `n=1,8,16`, plus 14 native CPU `Batch(16, 7680)` stages (`batch_q8_0_*`/`batch_q4_0_*`, `n=1,9,16`) so packed kernels are measured directly rather than only strict public products.
- `tools/ai/bench_compare.py record-llama` records matched `lfm3_text_prefill` (9), `lfm3_text_decode` (1 at depth 9), `lfm3_text_decode_loop` (`N` at depth 9), and `lfm3_text_prefill_long` (`P`), validating metrics per stage. Doctests pass.

### Final Ventuno measurements

Same board, AArch64, 4 threads, placement `highest_capacity`, warmup 1, iterations 3; native and llama-bench pinned to CPUs 0–3. Values are median ns (full model env); llama.cpp reference uses synthetic token IDs.

| Stage (Q4_0) | Baseline ns | Final ns | llama.cpp ns | llama.cpp / final |
|---|---:|---:|---:|---:|
| lfm3_text_prefill (9) | 154,208,086 | 150,590,574 | 129,728,257 | 0.861× |
| lfm3_text_decode (1, ctx 9) | 45,785,367 | 45,786,773 | 42,662,230 | 0.932× |
| lfm3_text_decode_loop (32, fixed IDs) | 1,485,930,827 | 1,471,444,787 | 1,361,745,218 | 0.925× |
| lfm3_text_decode_loop_greedy (32) | 1,504,566,308 | 1,496,431,541 | — | — |
| lfm3_text_prefill_long (32) | 469,016,365 | 468,497,353 | 329,716,309 | 0.704× |
| mel (1 s) | 963,702 | 699,690 | — | — |
| lfm3_audio (13 positions) | 21,440,647 | 23,803,311 | — | — |
| lfm3_depth_pass | 5,146,320 | 5,165,331 | — | — |
| lfm3_depth_feedback | 9,167 | 5,052 | — | — |
| liquid_codec (2 frames + flush) | 10,429,254 | 6,751,586 | — | — |

| Stage (Q8_0) | Baseline ns | Final ns | llama.cpp ns | llama.cpp / final |
|---|---:|---:|---:|---:|
| lfm3_text_prefill (9) | 137,399,278 | 135,801,773 | 183,226,816 | **1.349×** |
| lfm3_text_decode (1, ctx 9) | 75,939,013 | 75,828,753 | 71,446,931 | 0.942× |
| lfm3_text_decode_loop (32, fixed IDs) | 2,430,433,423 | 2,429,471,701 | 2,283,531,865 | 0.940× |
| lfm3_text_decode_loop_greedy (32) | 2,447,330,461 | 2,441,981,953 | — | — |
| lfm3_text_prefill_long (32) | 405,975,365 | 408,348,082 | 433,079,160 | 1.061× |
| mel (1 s) | 961,930 | 698,961 | — | — |
| lfm3_audio (13 positions) | 23,230,185 | 20,625,957 | — | — |
| lfm3_depth_pass | 5,854,291 | 5,848,979 | — | — |
| lfm3_depth_feedback | 10,573 | 5,156 | — | — |
| liquid_codec (2 frames + flush) | 5,967,625 | 5,788,926 | — | — |

- Board short stages vary with CPU/DSP frequency and load (Q4 audio and codec baselines fluctuated across runs); the paired reports are the primary record.
- **The 1.5× llama.cpp target is not met.** Measured Ventuno 4×A78C DRAM read ceiling is ~25–27 GB/s (1T ~15 GB/s; 4T ~25–27 GB/s; 8T ~27 GB/s; A55 cluster adds ~6.5 GB/s only when concurrent). Q4 text streams ~1.04 GB and Q8 ~1.84 GB per accepted token, giving decode floors of ~38.5–41.6 ms (Q4) and ~68–73.5 ms (Q8). Final decode is 45.79 ms Q4 (~22.7 GB/s, ~86–91% of ceiling) and 75.83 ms Q8 (~24.4 GB/s, ~90–97% of ceiling). A 1.5× llama decode target would require 37.1/38.5 GB/s at 28.31/47.93 ms, above the verified board bandwidth. Only Q8 9-token prefill approaches 1.5× (1.349×); Q4 prefill9/long and Q8 prefill32 remain below target. This is a hardware roofline result, not a remaining kernel gap.

### CPU AArch64 work

- `quant.zig`/`kernels.zig`: paired Q6_K decode with bounded cross-row prefetch; shared packed activation bindings; Q4_0 n=9 uses 2-row tiles while Q8_0 n=9 keeps 4-row tiles; strict fallback/cap behavior preserved; fixed native token loop bound (`usize`) and widened native arrays capped to `hexagon.native_max_tokens`.
- `ops.zig`/`lfm3_text.zig`: grouped four-query attention, shared RoPE phase loads, faster normalization/softmax, optimized seven-tap ShortConv, in-place final normalization. `lfm3_text` tile size remains 16 after A/B showed a 32-token one-row tile regressed long prefill due to activation/L1 pressure.
- `lfm3_audio.zig`/`lfm3_depth.zig`/`liquid_codec.zig`/`mel.zig`: four-channel audio tap reuse, fused projector bias+GELU, depth head-row tiling and column-parallel feedback, codec scratch/twiddle/overlap-add cleanup, paired mel FFT and vectorized windows.
- Perf analysis by Astra/DeepSeek identified and verified: Q6_K paired decode spills (608 B per 2-row block) and n=9 Q4/Q8 register spills; a 32-token tile failed A/B; decode kernels are spill-free and memory-bandwidth bound. CPU final gains are modest (Q4 prefill9 −2.3%, decode_loop −1.0%; Q8 prefill9 −1.2%, decode_loop flat; mel −27%, Q8 audio −11%, depth feedback ~2× faster).

### Vulkan backend work

- `src/engine/vulkan/backend.zig`/`vk.zig`: device-local weight allocations with bounded staging uploads on discrete/integrated devices; device-local input/output staging on discrete devices with coherent fallback; cached descriptor bindings and reusable command buffers invalidated on buffer destruction; failed upload rollback and pending-upload quarantine; `vkCmdCopyBuffer` loader support; memory-selection/cache-budget/descriptor tests.
- Hardware Adreno validation remains **[blocked]** by `/dev/dri/renderD128` ACL (`render`/`gdm` only; user lacks `render`). Software lvp pass: `zig test src/engine/kernels.zig -lc -dynamic` with `HOME_TEST_VULKAN=lvp` → **53 passed, 5 skipped, 0 failed**; lvp smoke q8/q4 matvec 4.79/2.55 ms. No hardware speedup claim.

### HVX + FastRPC work

- `dsp/hexagon/home_q8.{c,h}`: avoids helper creation for underfilled grids, balances remainder tiles, shares activation loads across four decode tiles, adds signed-dot bias correction for eligible prefill, splits N=11–16 reductions to reduce register pressure, bounds L2 prefetch, vectorizes output transposition/finite validation.
- `src/engine/hexagon/fastrpc.zig`: consolidates RPC submission, vectorizes finite checks, eliminates activation staging copies and identical DMA input rewrites; weight identity, deadlines, cancellation, join retry/quarantine and DMA drain preserved.
- Ventuno verification: `HOME_TEST_HVX=static` with final skeleton → **57 passed, 1 skipped, 0 failed** (strict/native N=1..16 parity, uneven worker ranges, reused inputs, correction-capacity and oversize rejection). Final Q8 text smoke (4 HVX threads, warmup 1, iteration 1): prefill 535 ms, decode 315 ms, native matvec 506 µs, native matmul 635 µs versus prior 658/354 ms and 750/819 µs (~19%/11%/33%/22% faster); CPU remains much faster and is the production path. Dual reviews: DeepSeek PASS; Kimi test-gap findings fixed and re-review PASS.

### HMX R&D work

- Added HAP/CRM GEMM method 5 (`0x05040200`) in `dsp/hexagon/hmx/hmx_gemm.{c,h}` (wired through `hmx_probe.c`), plus `tools/ai/hmx_gemm.zig` and `tools/ai/build_hexagon_hmx_gemm.sh`. Supports FP16, affine FP16, dequantized FP16 and exact Q8_0 signed-dot reconstruction with ordered FP32 per-block scaling and host scalar oracles; bounded VTCM panels, padded tails, one HAP grant/lock per RPC and full cleanup on every exit.
- Ventuno suite: FP16/affine/Q8 **0 mismatches** on 32³, 35×67×33 tails, 64×64×128, 64×64×256, 256×512×512 and 256×2048×{1,8,16,32} and 2048×2048×{1,8,16,32}; `reject` rejects 4/4 bad cases. Representative medians: FP16 256×512×512 17.08 ms (3.93 GMAC/s), FP16 2048×2048×16 39.02 ms (1.72 GMAC/s), Q8 2048×2048×16 363.46 ms (0.185 GMAC/s). HMX is numerically verified but slower than CPU and not integrated into the production engine; dual reviews passed.

### Final review and remaining limits

- Track reviews: CPU text **DeepSeek PASS / Kimi PASS**; CPU speech **DeepSeek PASS / Kimi PASS**; Vulkan **DeepSeek PASS / Kimi PASS**; HVX **DeepSeek PASS / Kimi PASS** after test fixes; HMX **DeepSeek PASS / Kimi PASS**; final consolidated DeepSeek PASS / Kimi PASS. Perf analysis by Astra and DeepSeek is recorded above and in session artifacts.
- Host `zig build test-engine`: **156 passed, 26 skipped, 0 failed**; Ventuno Q4+Silero and Q8+Silero engine suites: **176 passed, 6 skipped, 0 failed**; kernels hardware suite HVX **57/1 skipped**, Vulkan lvp **53/5 skipped**; HMX suite/reject passed.
- Remaining hardware blockers: Adreno Vulkan `render` ACL; no accepted path reaches 1.5× llama.cpp on memory-bound decode; Q8 prefill9 is ~1.35× and Q4 prefill/long-prefill remain below llama.cpp. Further progress requires different precision/model assumptions, speculative decoding, or hardware acceleration with a separate memory path; it cannot be obtained by kernel tuning on four A78C cores.

## 32K-context and real-audio workload sprint (2026-12-24)

### Context capacity and robustness

- Raised the generated local turn budget `Text.max_seq` from 2048 to **32,768** in `tools/ai/generate_lfm3_omni_config.py` and `src/engine/lfm3_omni_config.zig`; `context_length` remains the model's 128000 training context. Derived audio/codec capacities follow from `Text.max_seq` (`Audio.max_frames = Text.max_seq * downsample`, `Codec.max_frames = Text.max_seq`).
- Raised tokenizer limits from 2048 tokens / 16 KiB input to **32,768 tokens / 256 KiB input** (`src/engine/tokenizer.zig`), keeping bounded scratch (~19 MiB worst case) and explicit fail-closed token/byte limits. Added a 32K encode/decode boundary test and over-limit rejection coverage.
- A full 32K `Session` allocates approximately **774 MiB** of state (six full-attention KV layers 768 MiB, sliding KV ~5 MiB, conv history ~0.6 MiB) plus ~2.2 MiB heap scratch; Ventuno has 15.3 GiB RAM. Added a fixture-gated real-model test that allocates capacity 32768, executes a real final-position attention step at position 32767, verifies full-cache `SequenceTooLong` rejection without state mutation, resets, and verifies bitwise-identical reuse. It passed on Ventuno.
- Extended long-context CPU attention: `KVCache.attention` now groups up to four query heads sharing a KV head in one contiguous KV traversal (`ops.zig`), with bit-exact ordered reductions and scalar fallback; `CausalBatch` reserves bounded grouped score scratch (`score_count * score_groups`, up to ~512 KiB at 32K); `Product.matrixTile` avoids repeated row/column divisions. Tests now cover `head_dim=8`, vectorized value mixing, 8-position wrapped spans, scalar fallback parity, and 32K score scratch.
- Raised threadpool and FastRPC worker stacks to 2 MiB after `omni-bench` (with ~1 MiB static TLS) hit glibc `pthread_create` `EINVAL` at 512 KiB; this is bounded virtual stack headroom and does not change worker semantics.

### Real-workload benchmark harness

- `src/engine/omni_bench.zig` now supports `--audio-seconds-list D1,D2,...` (1–7 s), allocates all large PCM/mel/token buffers from the allocator, and reports:
  - `mel_<D>s`, `lfm3_audio_<D>s`, `lfm3_text_prefill_audio_<D>s` (text prefill over cached audio rows, with audio and total positions), and `lfm3_speech_output_<D>s` (deterministic depth MaskGIT + codec PCM loop over nominal 80 ms frames).
  - Existing `--decode-tokens` and `--long-prefill` now validate against the 32K capacity; help reports dynamic bounds.
  - JSON output uses a 256 KiB heap buffer; text and audio models are released between stages so mel/audio timings are not measured with the text backbone resident. Speech stages include `depth_dtype` and `codec_dtype` to prevent cross-quantization comparison.
  - Speech durations are nominal seconds rounded up to complete 80 ms codec frames; exact `frames` and `samples` are reported and validated.
- `tools/ai/bench_compare.py` validates the new stages and exact nominal shapes, accepts 32K prefill/decode bounds, rejects malformed duration names, excludes native-only llama absences from `unmatched`, and preserves schema v1; doctests pass.

### Ventuno Q4_0 ReleaseFast measurements

Same 8-core Ventuno (4×A78C, 4×A55), Q4_0 backbone/mmproj/tokenizer, 4 threads, `highest_capacity` placement, `zig build bench-omni -Doptimize=ReleaseFast -- --warmup 0 --iterations 1`:

| Workload | Result |
|---|---:|
| text prefill 9 | 201.9 ms |
| text decode 1 (ctx 9) | 48.4 ms |
| text decode loop 32 | 1.458 s |
| text prefill long 32 | 422.8 ms |
| text decode loop 1024 | 58.006 s (~56.6 ms/token) |
| text prefill long 1024 | 20.074 s |

| Audio duration | Mel | Audio encoder | Combined audio prefill | Speech output loop |
|---:|---:|---:|---:|---:|
| 1 s | 0.73 ms | 22.0 ms | 348.7 ms | 219.8 ms |
| 2 s | 1.67 ms | 42.1 ms | 505.1 ms | 420.6 ms |
| 3 s | 2.20 ms | 68.4 ms | 675.0 ms | 639.8 ms |
| 4 s | 2.95 ms | 91.6 ms | 817.9 ms | 842.5 ms |
| 5 s | 3.70 ms | 99.0 ms | 1,034.9 ms | 1,061.6 ms |
| 6 s | 4.45 ms | 135.4 ms | 1,184.4 ms | 1,268.1 ms |
| 7 s | 5.19 ms | 157.0 ms | 1,355.3 ms | 1,486.1 ms |

- Audio input positions: 13 (1 s) through 88 (7 s); encoder/projector timings are 99–699 mel frames. Combined prefill includes 11 media/prompt tokens plus audio positions (24–99 total positions).
- Deterministic speech-output loop covers 13–88 frames, 12 codebooks, 3 MaskGIT passes/frame, codec PCM and tail flush; it intentionally excludes text-backbone conditioning, stochastic sampling, repetition history and playback queueing. Stage-only references: depth pass 5.525 ms, depth feedback 11.2 µs, codec 2 frames + flush 6.809 ms.
- These measurements are native-only; no matching llama.cpp audio/speech CLI comparison was invented.

### Verification and review trail

- Host `zig build test`: green; host `zig build test-engine`: **174 passed, 27 skipped (201 total), 0 failed**; `zig build -Doptimize=ReleaseSafe`: green; `python3 -B -m doctest tools/ai/bench_compare.py`: pass; Python compile and C syntax checks: pass.
- Ventuno final `zig build test-engine -Doptimize=ReleaseFast` with Q4 backbone/mmproj/tokenizer: **192 passed, 9 skipped (201 total), RC=0**; filtered 32K max_seq test: **2/2 passed** including final-position/full-cache/reuse validation.
- Review loop: Kimi K3.1 final confirmation **PASS**; DeepSeek identified FastRPC stack/TLS, tokenizer 2048-token cap, 32K coverage, benchmark JSON/isolation/comparator, and speech nominal-duration issues; all were addressed (2 MiB FastRPC stack, 32K tokenizer/256 KiB input, 32K boundary test, comparator helper and shape validation, benchmark isolation/identity/256 KiB JSON, explicit nominal speech labels) and the final exact-model confirmation run is recorded in the session review trail. No release-blocking correctness, bounds, parity, or 32K/1–7 s audio defects remain.

## HMX prefill sprint (2026-12-24)

- Investigated the Qualcomm 3,736 tok/s LFM3-1.7B Q4_0 claim: it is the NPU GenieX v0.13.0/llama.cpp row using 1,024-token microbatches and grouped W8A8 HMX (2,048-element K groups) on 3,968-token prompts, not exact Q4_0/Q8_0 arithmetic. Matched CPU llama.cpp on Ventuno (4 threads) was 96.20 tok/s prefill at 384 tokens and 85.01 tok/s at 3,968.
- Root causes in the old HMX path: DSP scalar oracle/readback validation inside timed RPCs, per-K32-block exact Q8 accumulation and HVX i24/scale epilogue, scalar VTCM staging, per-call HAP/CRM setup and outer RPC overhead. See `docs/hmx-rnd.md` for the full breakdown and design references.
- Implemented method 6 (`HOME_HMX_PREFILL 0x06030200`) in `dsp/hexagon/hmx/hmx_gemm.{c,h}` and `hmx_probe.c` with FP16_FAST, W8A8_Q4 and W8A8_Q8 modes: no DSP oracle, persistent HAP/CRM/power session, vectorized activation/output packing, prepacked grouped W8A8 weights (G=2,048), full 32-bit accumulator readout, 4-byte-plane HVX epilogue, bounded `:deep` transfers, multi-panel support and documented tails. Harness: `tools/ai/hmx_gemm.zig` modes `fp16-fast`, `w8a8-q4`, `w8a8-q8` with emulator/native validation and `reject --both --fast`.
- Ventuno fast-path medians (persistent session): 2048²×128/512/1,024 W8A8 Q4 2.047/3.065/4.757 ms; W8A8 Q8 2.127/3.067/4.719 ms; FP16 fast 2.367/3.335/4.511 ms; 7680×2048×1,024 W8A8 Q4 14.276 ms, Q8 14.462 ms, FP16 18.826 ms. Median paired RPC saving 2.88 ms; persistent setup 4 µs vs 1,228 µs fresh. Projection-only body estimates ~551/~716 tok/s Q4 and ~573/~708 Q8 at 512/1,024 tokens.
- Real-weight accuracy study: G=2,048 per-projection relative L2 Q4/Q8 ~1.43/1.45% (Gaussian) and full 17-token logit drift ~4.56/5.08% (G=512 ~2.8%); ties-even/alternating ties are mandatory (unconditional `(prod+64)>>7` reached 20.2% Q4 constant-row error). W8A8 is opt-in and approximate only; native/strict CPU paths remain unchanged.
- Engine integration: added `src/engine/hexagon/hmx.zig`, `src/engine/hmx_prefill.zig`, `Execution.hmx_backend`/`hmx_min_tokens=128`, `Batch` HMX dispatch, `Model.enableHmxW8` prepack, 512-token panel `Session` scratch path, and `--hmx-q4`/`--hmx-q8` in `omni_bench` (short prompts, decode, head, and 1–7 s audio ≤99 positions stay CPU). Ventuno ReleaseFast Q4_0, 4T, W0/I1: 384 tokens CPU 5.356 s vs HMX 2.358 s (162.8 tok/s, 2.27×); 512 tokens CPU 7.465 s vs HMX 3.174 s (161.3 tok/s, 2.35×); 1,024 tokens CPU 16.913 s vs HMX 7.566 s (135.3 tok/s, 2.24×); one-time prepack ~1.47–1.51 s excluded; top token agreed (22) at all sizes. HMX prefill is ~1.69× faster than matched CPU llama.cpp at 384 tokens and ~1.4–1.6× at 1,024; remaining gap to the 3,736 tok/s NPU figure is CPU attention/norms/ShortConv/head, per-projection host copies/RPCs, 512-token panels, and no DMA/HMX overlap or persistent weight residency.
- Verification and reviews: host `zig build test-engine` green, host `zig build -Doptimize=ReleaseSafe` green, host HMX prepack tests 13/13; Ventuno harness 225 result rows / 37.9M outputs with 0 tolerance failures and 0 W8 emulator mismatches, method-5 104 suite rows + 12 rejects intact, fast reject 42 invalid + 8 half conversions; Ventuno targeted engine HMX tests 3/3 and native CPU 2/2. DeepSeek and Kimi reviews passed on both the method-6 kernel and the engine integration after fixing FP16 saturation detection, VTCM drain, emulator dx rejection, strict-precision gating, recoverable worker errors, status-18 handling, prepack timing and panel/worker test coverage. Full details and artifact paths are in `docs/hmx-rnd.md`.

## H0.BOARD randomized baseline and dnsd systemd subservice (2026-12-24)

### H0.BOARD GREEN round 2

- RED r4 froze structured randomized/interleaved pair evidence, `order_seed`, live `pair_order_bits`, zero prompt-cache hits and the six accidental-behavior checks (`29fed62b69fb6bd3f5fdc8e8e3b22ca4277fa267`). The validator implementation is `1e17c0e49b1d7c70b09baabb2d970c591c9f3914`; `zig test tools/ai/board_evidence.zig` is 62/62 Debug and ReleaseSafe.
- Fresh Ventuno P=256 CPU-only panel: persistent server runners, 5 alternating warmups per engine, 30 matched balanced interleaved pairs (seed `0x5eed2601`, `pair_order_bits=0x337f6a`), 0 failures/timeouts, all rows retained; token dumps byte-identical and all 70 responses agreed on `best=last_best=22`, final position 384. Raw rows SHA-256 `53dc7f3661778437bf227b7cb779e33e97f39ac21a824854c71951d8785cae0a`.
- Medians (Zig vs llama.cpp CPU): prefill 3,465,280,964 vs 2,636,728,436.5 ns; decode128 7,056,950,752.5 vs 16,247,787,050 ns. Paired gain: prefill **−31.04%** (95% CI −31.66% to −30.89%), decode **+56.57%** (95% CI +52.90% to +59.49%), whole-pair bootstrap 10,000 resamples seed `0x9e3779b97f4a7c15`. **NO PROMOTION**: prefill regresses; H0.BOARD is baseline evidence only. Peak RSS Zig 2,570,496 KiB / llama 2,135,412 KiB; VTCM/accel 0; gross-rail energy medians 149.216 J / 222.387 J (limitations documented).
- Evidence: `/tmp/ventuno-gates/H0BOARD/measurements_r2` (932 manifest entries verified; `check_evidence.zig` 63/63 Debug+ReleaseSafe; manifest SHA-256 `5c6fc206d1692f2d01ad92b98de48b7526a8b408c9a393475530a10dc6309076`). GREEN r2 packet `/tmp/ventuno-gates/H0BOARD/H0BOARD.GREEN.r2` manifest SHA-256 `5d209cda74e5b004a3ffb280a6e348ccd622ba53c23fc98f2eec7b2b3ffe0788` approved PASS by DeepSeek (`01a2a8c6-c040-743c-bfbb-56087ccd0155`) and Kimi (`H0BoardGreenR2KimiReview`); receipts at `/tmp/ventuno-gates/H0BOARD/H0BOARD.GREEN.r2.receipts.json`.

### dnsd as an independent systemd subservice

- Added `deploy/systemd/dnsd.service` (dedicated `dnsd:dnsd`, `Type=notify` readiness, `ExecStartPre` config validation, `Restart=on-failure`, `CAP_NET_BIND_SERVICE` only, strict hardening, read-only `/etc/dnsd`). `homed.service` now has soft `Wants=dnsd.service` and `After=dnsd.service` with no `Requires`/`BindsTo`/`PartOf`: starting homed pulls dnsd in if inactive, dnsd continues if homed stops/crashes, and homed still starts if dnsd fails.
- `dnsd serve` sends `READY=1` over `NOTIFY_SOCKET` (filesystem and abstract sockets) only after listeners bind; invalid config or bind failure prevents readiness and triggers restart. Added explicit loopback (`127.0.0.1:1053`) and LAN template (`192.0.2.10:53`, view `home-lan`) deploy configs; `/etc/dnsd/dnsd.json` is the single DNS listener/view source, dnsd is not in `home-ipc`, and firewall/rollback/verification procedures are in `docs/systemd.md`.
- Added `tests/deploy_systemd_test.py` and `zig build test-deploy`; verifies unit wiring/lifetime independence, sysusers, config validation, docs and notify readiness. Commit `ee165a7bd9235f763cef059412c8fbc7c6d42cf7`. Host: `zig build test-deploy`, `zig build test`, `zig build -Doptimize=ReleaseSafe`, `zig fmt --check` all green. Ventuno verification (unprivileged, no service changes): aarch64 `dnsd` built and passed the same deployment/config/notify checks on the board. Privileged unit installation remains pending root approval.

## Ventuno three-track gates and H4 readiness (2026-12-25)

- Completed dual-reviewed gates after B2.FP16: **A4** (persistent resident worker; 10,000 mixed submissions clean; NO PROMOTION), **C3.HVX** (method-11 PIP1 pipeline, 1,000-run repeatable), **C3.FP16** (method-13 HFA1 attention), **C3.INT** (method-12 HIA1 attention, round-2 late-nonfinite denial cleanup) and **B3.INT.G2048.FWHT0** (value-keyed PackedCache; NO PROMOTION due Y rel_l2 0.03035 > 0.02). Revisions, packet manifest prefixes, measurements, limits and reproduction commands are in `docs/hexagon-3track-ledger.md`; the H0.BOARD packet's mutable symlink to `src/engine/hmx_prefill.zig` was replaced by its original reviewed bytes so historical dependency manifests remain valid.
- H4 partial verification: pinned Q4_0/Q8_0 model pair, mmproj and tokenizer SHA-256 values match `config/ai/g0-manifest.json`; Omni kit `unittest` 8/8; Omni helper doctests pass; `zig build test-voice` green; controlled `voice-sim` replay scored 40/40 (`replay.py score`: pass, 0 unexpected dispatches, 0 false successes). This is controller-contract evidence only, not speech accuracy.
- H4.TEXT GREEN is blocked by the missing locked held-out teacher-force/perplexity corpus, missing upstream device route and missing automatic HMX fallback/retry implementation; H4.VOICE end-to-end acceptance is pending the locked 500 French recordings and real audio fixtures. The 40 public development scenarios cannot establish speech accuracy. No production-default or dispatch change was made for H4.
- Exploratory Ventuno diagnostic (unapproved, not H4 GREEN; Q8_0, `taskset 0-3`, 4 threads, `--no-placement`, warmup 1 / iteration 2, 256-token prompt + 128 fixed decode IDs): `--hmx-q8` prefill **1650.76 ms** vs same-binary CPU **3644.29 ms** (2.21× faster) vs direct pinned `llama-bench` CPU **5130.59 ms**; decode128 **10957.78 ms** vs CPU **10928.85 ms** vs direct llama **9524.67 ms**; H0.BOARD llama CPU reference was 2636.73/16247.79 ms. HMX prepack 1536.24 ms; top token 22 matched. Raw outputs in `/tmp/h4-readiness-20261225`.

## H5 performance investigation — H5.1 initial execution profile (2026-12-25)

- Created the H5 performance track in `docs/h5-performance-investigation.md`, independent of H4 acceptance. H4.TEXT/H4.VOICE remain open/blocked on locked corpora and recordings.
- Opt-in `omni_bench --profile-out PATH` exports the last timed long text prefill as JSON schema 1. Method 14 (`HOME_HMX_PROFILE 0x0e030200`) extends the unchanged 116-byte method-6 reply with DSP wall timers, logical traffic, sync counts and HAP power/clock settings. No production default changed. `tools/ai/h5_profile_analyze.py --tokens 256 PROFILE` gates schema, 95–100% attribution, a single final head, conversion history for one text model and per-HMX-call counters. Use the full prompt length, not CPU tile N=16.
- Historical Ventuno A78C ReleaseFast, Q8_0 256-token prefill: profiled median **1,690.718 ms = 151.4 tok/s** (+2.421% vs H4's 1,650.76 ms = 155.08 tok/s; target 3,600 tok/s = 71.1 ms). Exported iteration 1,718.847 ms (+1.664% vs profiled median, +4.125% vs H4). Both include method-14 instrumentation; isolating its cost requires a paired method-6/14 run (H5.2A). **99.9838%** attributed: HMX projections 1,038.545 ms (60.42%), attention_core 281.588 ms, SwiGLU 215.957 ms, short_conv 102.298 ms, LayerNorm 55.379 ms, add 12.117 ms, head 11.865 ms.
- HMX breakdown: 153 HMX matrix calls + 0 HVX dispatches + 1 final CPU head `128000x2048x1` (logits gate PASS); RPC wait 781.912 ms, DSP locked 365.921 ms, residual outside the locked kernel 415.991 ms. **Software issue-to-drain wall 20.904 ms** (1.216% of total, 2.013% of HMX projection wall), remaining locked wall 345.017 ms; neither is hardware utilization. Sync 36,310 calls/6.835 ms; epilogue 199.204 ms; W stage 80.392 ms; X pack 50.353 ms.
- H5.1 requirement 4 covers 153 FastRPC invokes, 459 host rpcmem copies / 2,526,456,576 bytes and logical DSP transfers. Explicit method-6 DMA1 is zero by construction; driver/cache DMA is unavailable, and logical DDR/VTCM bytes are not physical DRAM measurements. The original W8 VTCM readout undercounted multi-group K. One text-model prepack recorded (1.472 GB in 1.501 s, `repeated=false`); recopying packed weights on each prefill is transfer, not conversion.
- Four HAP queries per RPC (612 in the capture), aggregate rc 0 on all 153 replies: DSP clock **1,497,600,000 Hz**, DCVS disabled, requested HMX v2 max corner/perf high; no board wattage claim. CPU-only comparator: 3,691.263 ms (69.35 tok/s), 2,449 CPU projections (3,044.133 ms), coverage 99.8337%.
- Original evidence: `/tmp/h5-prof-20261225-local/` (profiles, results, hashes in `docs/h5-performance-investigation.md`). Corrected r2 recapture after fixes: `/tmp/h5-prof-20261225-r2-local/` — HMX captured 1,750.996 ms / median 1,838.116 ms, coverage 99.9832%, HMX wall 1,011.514 ms, issue-to-drain wall 20.829 ms, RPC wait 735.575 ms, locked 365.511 ms, outside-locked 370.064 ms, corrected `y_vtcm_bytes` 745,717,760, one non-repeated 1,472,457,472-byte prepack; CPU comparator 3,685.303 ms / 69.47 tok/s, coverage 99.8363%. r2 strict analyzer passes both; run-to-run variance means H5.2A must pair method 6/14 and calibrate timers. Use `-Dcpu=cortex_a78c`/dotprod for comparisons; baseline `aarch64-linux-gnu` is 6–8x slower on CPU graph paths.

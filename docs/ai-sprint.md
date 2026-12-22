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
| G0 — Reproducible inputs | in progress; engine foundation green, input selection blocked | Engine loader/CPU/voice/manifest landed. zztok license/LFM3 support, wake word and Silero conversion remain blockers |
| G1 — Direct speech feasibility | pending | Requires provisioned model pair, reference runner and selected wake/VAD inputs |
| G2 — Device authority | pending | Existing homed policy/resolver tests are baseline; voice submit boundary is now present |
| G3 — Board and acoustics | pending | Ventuno probe facts recorded in source plan; CPU engine not yet run on board acoustics |
| G4 — Native text inference | pending | Requires G0/G1 and LFM3 tokenizer/template implementation |
| G5 — Native speech input | pending | Silero VAD + Omni audio encoder |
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
- zztok revision `df6e55008d4ca884879000f22ab406d0ef80c022788f50e40bfa6543502a1e50`: license `not yet selected`; pinned compiler targets a different tokenizer pipeline. LFM3 `tokenizer.json` is byte-level BPE with 124,893 base vocab entries, 293,320 merges, 140 added tokens, null normalizer, Split+ByteLevel pre-tokenizer, ByteLevel post-processor/decoder; upstream zztok compiler/fixture support and license decision are required.
- Wake-word model/phrase selection and Silero VAD offline graph/weight conversion remain pending. Silero VAD is MIT-licensed (v6.3 release observed); no weight hashes are invented. Wake phrase/weight licenses must be chosen by the owner.
- No Q8/Q4 GGUF files are provisioned in the repository; runtime must never download them.
- G0 is therefore **not** marked complete; engine foundation is ready for G1 reference work and G2 hardening once the input choices are made.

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

1. Choose and license-pin the wake-word model/phrase and Silero VAD weights/graph; export offline to the engine format with reference vectors.
2. Extend zztok for the pinned LFM3 tokenizer fixture and resolve its license before vendoring; verify bit-identical IDs/decode against Hugging Face reference and llama.cpp.
3. Provision the Q8_0/Q4_0 GGUF pair and a pinned llama.cpp reference runner for G1; record build flags and per-layer reference fixtures.
4. Run G1 direct speech feasibility (30 development commands) and G2 device-authority hardening; then complete G3 board/acoustics and G4 native text.

## Commit log

- `f380deb` `feat: add native inference engine foundation` — G0 engine/tensor/GGUF, CPU arena/pool/kernels/bench, voice boundary and manifest, dual-review fixes, sprint evidence.
- Pending next commit: Ventuno target microbenchmark evidence above (documentation only).

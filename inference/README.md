# inference

Local Zig inference for LFM3-Omni, Silero VAD, openWakeWord and NeuTTS
(Mini 1 and Nano French). Bring your own models, voices, audio source and sink.
The CPU library needs no C inference runtime, libc, Python, network or parent
checkout. It neither downloads assets nor starts a service.

## Build

Use Zig 0.17.1 (minimum 0.17.0). Run these commands **in this directory** or
in a standalone copy. The first two need no model files.

```sh
zig build test
zig build install-speech install-omni -Doptimize=ReleaseFast

# Static Linux speech tools for Cortex-A53 (UNO Q)
zig build install-speech -Doptimize=ReleaseFast --prefix zig-out/a53 \
  -Dtarget=aarch64-linux-musl -Dcpu=cortex_a53
# Linux Omni tools for the common CPU tier on VENTUNO Q
zig build install-omni -Doptimize=ReleaseFast --prefix zig-out/a55 \
  -Dtarget=aarch64-linux-gnu -Dcpu=cortex_a55
```

`install-speech` installs `neutts`, `neutts-nano`, `silero-vad`, `openwakeword`
and `audio-bench`. `install-omni` installs `omni-bench` and `omni-pack`.
Examples use the host `zig-out/bin`. Build `homed` and `omni-infer` from the
parent project, not this package.

Choose an ISA supported by **every** core that can run the process. For newer
AArch64 targets, `-Dcpu=cortex_a53+dotprod` and
`-Dcpu=cortex_a53+dotprod+i8mm` explicitly enable integer projection kernels.
These are separate binaries, **not safe on a real A53**. `cpu_dot.tier` is a
compile-time choice, not a runtime probe. Neither extension turns F32 paths
into quantized ones. Budget for mapped files, packed weights and session
caches separately; cross-compilation alone says nothing about RAM or latency.

## Use from Zig

Place the package at `vendor/inference` in your project and add this entry to
`.dependencies` in `build.zig.zon`:

```zig
.inference = .{ .path = "vendor/inference" },
```

In `build.zig`, using your executable's `target` and `optimize`:

```zig
const dep = b.dependency("inference", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("inference", dep.module("inference"));
// Only needed by the LFM3 example below.
exe.root_module.addAnonymousImport("lfm3_pins", .{
    .root_source_file = dep.path("config/ai/g0-manifest.json"),
});
```

Use `const infer = @import("inference");` and `const speech = infer.speech;`.
For speech alone, use `exe.root_module.addImport("speech", dep.module("speech"));`
and `@import("speech")` **instead**. Don't import both module roots into one
binary. On Linux set `.use_llvm = true, .use_lld = true` on the executable for
libc-free linking with the bundled [zztok](vendor/zztok/README.md#vendored-copy).
Its author-owned tokenizer code has separate terms from the model files.

Use immutable regular files, not symlinks or Git LFS pointers. Do not truncate
or modify live mappings. Keep the allocator `a`, `std.Io` value `io`, models
and any borrowed pools alive through use. Keep owners at stable addresses;
serialize calls on each session, stream and pool. `deinit()` borrowers before
owners. For TTS, `next()` returns `null` at EOF; consume or copy borrowed mono
24 kHz `[]const f32` PCM before the next pull. Errors terminate the stream.
Only `cancel()` may race a pull; join before teardown.

## LFM3-Omni-2B

Use the [GGUF release](https://huggingface.co/LiquidAI/LFM3-Omni-2B-GGUF/tree/d508b88f08a5b4286f2d2805a6a8d69a0ff44c72)
and the original [base tokenizer.json](https://huggingface.co/LiquidAI/LFM3-Omni-2B/tree/481be81f08f3a8f6bec402b3f413a8f07fa9f660)
(LFM Open License v1.0). [File pins](config/ai/g0-manifest.json) cover Q4_0
and Q8_0. Pass the size and SHA-256 for **each** GGUF: structural checks alone
don't authenticate it. `Generator` checks the tokenizer JSON itself.

This text-only example expects `LFM3-Omni-2B-Q4_0.gguf` and `tokenizer.json`
in the working directory. Reuse the generator for successive turns.

```zig
const std = @import("std");
const infer = @import("inference");
const a = std.heap.smp_allocator;

pub fn main(init: std.process.Init) !void {
    const pins = try infer.manifest.validate(@embedFile("lfm3_pins"));
    const p = pins.q4_0.backbone;
    var models = try infer.lfm3.Models.init(a, init.io, .{
        .backbone = .{ .path = p.name, .options = .{
            .expected_size = p.size_bytes, .expected_sha256 = p.sha256,
        } },
    });
    const result = chat(init.io, &models, pins.base.tokenizer.name);
    try models.deinit();
    try result;
}

fn chat(io: std.Io, models: *infer.lfm3.Models, tokenizer: []const u8) !void {
    var gen = try infer.lfm3.Generator.init(a, io, models, tokenizer, .{}, 2048);
    defer gen.deinit();
    var out: [4096]u8 = undefined;
    const reply = try gen.turn(.{
        .user_prompt = "What is the capital of France?",
        .max_tokens = 32, .output = .{ .buffer = &out },
    }, null);
    try std.Io.File.stdout().writeStreamingAll(io, reply.content);
}
```

Capacity includes prompt, history and reply (maximum 32,768 tokens).
`reply.content` aliases `out`; with `.output = .{ .owned = .{ .allocator = a,
.max_bytes = 4096 } }` free it with `a.free`. Pass a sink with `write(piece)`
and `finish()` instead of `null` to stream bytes; boundaries can split UTF-8.
Use `.retain = true` on every conversational turn, `gen.clear()` before a new
system prompt or one-shot turn, and `.cancel = &token` for per-turn cancellation.

For audio add `.mmproj` with the same preset's `mmproj-` file and pins.
`models.audioSession(a, frames, .{})` encodes `infer.mel.extract` features
from mono 16 kHz F32 PCM. Use `models.textSession(a, capacity, .{})` with
`infer.omni_prompt.prefill` for projected audio. `models.speechSession(a, .{})`
renders post-norm hidden states to 24 kHz PCM; `Generator.turn` is text-only.

## Silero VAD and openWakeWord

Both streaming APIs consume one mono 16 kHz `i16` at a time.

- **Silero v6.3** (MIT): supply the [pinned 16 kHz F32 GGUF](config/ai/silero-vad.json),
  not ONNX. The parent checkout provides an optional offline converter:
  `python3 tools/ai/convert_silero_vad.py --input silero_vad.onnx --output silero_vad_v6.3_16k.gguf`
  (Python 3.11+, ONNX and NumPy at conversion time only).
- **[openWakeWord v0.5.1](https://github.com/dscripka/openWakeWord/releases/tag/v0.5.1)**:
  put `melspectrogram.onnx`, `embedding_model.onnx` and the selected
  `<head>_v0.1.onnx` in one directory. [Exact pins](src/wake/onnx.zig);
  no ONNX Runtime. Pretrained weights: [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/).

```zig
const vad = speech.vad_stream;
var model = try speech.silero_vad.Model.init(a, io, gguf_path, vad.pinned_options);
defer model.deinit();
var stream = try vad.Stream.init(a, &model, .{});
defer stream.deinit();
const detector = try speech.openwakeword.Detector.initHead(a, io, wake_path, .alexa);
defer detector.deinit();
for (samples) |sample| {
    if (try stream.push(sample)) |obs| try sink.onVad(obs);
    if (try detector.pushScores(sample)) |scores| try sink.onWake(scores.values[0..scores.len]);
}
if (try stream.finish()) |obs| try sink.onVad(obs);
```

Here `sink` supplies your callbacks. VAD returns a probability and optional
endpoint every 512 samples. `finish()` pads a partial hop, not the sample
clock, and doesn't force an end. Wake scores arrive every 1,280 samples;
the first five blocks are zero. `push()` returns a scalar for binary heads;
`timer` requires `pushScores()` in `speech.openwakeword.timer_classes` order.
Call `reset()` on each before a new recording.

```sh
zig-out/bin/silero-vad "$VAD" < input.s16le
zig-out/bin/openwakeword --head hey_jarvis "$OWW" input.wav
```

`silero-vad` reads headerless s16le and writes JSON lines `{"start":N}` or
`{"end":N}` (sample offsets, end exclusive). `openwakeword` requires PCM16
WAV and prints peak scores, one per class for `timer`. Heads: `alexa` (default),
`hey_jarvis`, `hey_mycroft`, `hey_rhasspy`, `timer`, `weather`.

## NeuTTS Mini 1

Obtain access to [neuphonic/neutts-mini-1](https://huggingface.co/neuphonic/neutts-mini-1/tree/0d00c58515ae2063ef41a9781a64005a0bab6ed0)
(NeuTTS Open License 1.1). Put `neutts-backbone-q8_0.gguf` and
`neutts-decoder-q8_0.gguf` together. Use an authorized MTV1 voice and its
matching transcript, not WAV. This example uses [amelia.mtv](https://github.com/neuphonic/neutts/tree/508ae30ef672c0c523365d1671fbbd29851ada4d/neutts/voices).

```sh
zig-out/bin/neutts --model-dir "$MINI" --voice "$AMELIA" \
  --transcript 'It is part of the National Underground Railroad Network' \
  --text 'Hello there.' --lang en --seed 42 --threads 4 --bench > hello.s16le
```

Use spoken words, expanding numbers and abbreviations. Defaults: `--lang en`,
`--seed 42`, `--threads 1` (1–4), `--max-frames 375` (1–375 audible 80 ms
frames). Both TTS CLIs stream **raw mono 24 kHz s16le** for PCM. `--bench`
writes timings to stderr, not into the stream.

```zig
const mini = speech.neutts;
var model = try mini.Model.init(a, io, mini_dir);
defer model.deinit();
const stream = try mini.Stream.init(a, &model, .{
    .voice_bytes = mtv, .transcript = transcript, .text = text,
});
defer stream.deinit();
while (try stream.next()) |pcm| try sink.writeSamples(pcm);
```

`mini_dir` is an open `std.Io.Dir`; close it after model initialization.
Keep `mtv` alive through stream teardown. [MTV1](src/neutts/voice.zig) is
`MTV1`, three little-endian `u32` values (frames, 512, event count), then
512 F32 latents per frame and signed `i32` timing events, all little-endian.

## NeuTTS Nano French

Obtain the original [Nano French release](https://huggingface.co/neuphonic/neutts-nano-french/tree/f2a71c94f7402c41dde5d64f2d9398008061c789)
under its [own terms](https://huggingface.co/neuphonic/neutts-nano-french/blob/f2a71c94f7402c41dde5d64f2d9398008061c789/LICENCE).
Keep `config.json`, `tokenizer.json` and `model.safetensors` together. All
three are pinned; `--precision q8` packs from the original F32 file, not GGUF.

`--voice` is a **headerless, nonempty sequence of little-endian signed i32**
NeuCodec reference codes, each 0–65535, in time order (at most 2,048 codes).
Use a pre-encoded voice you have permission to use and its exact transcript.
No WAV, MTV1 or tensor container. The API takes `[]const u16` instead.
The formatted prompt, reference codes and `--max-tokens` must fit 2,048 tokens.

```sh
zig-out/bin/neutts-nano --model-dir "$NANO" --voice "$VOICE_I32" \
  --transcript "$TRANSCRIPT" --text 'Bonjour.' --codes > speech.u16le
zig-out/bin/neutts-nano --model-dir "$NANO" --voice "$VOICE_I32" \
  --transcript "$TRANSCRIPT" --text 'Bonjour.' --codec-dir "$CODEC" \
  --codec-sha256 "$CODEC_SHA256" --bench > bonjour.s16le
```

Choose **one** output mode. `--codes` emits raw **u16le** codes, not PCM or
the i32 voice format. PCM requires separate access to the gated canonical
[neuphonic/neucodec](https://huggingface.co/neuphonic/neucodec/tree/a940021324df13a07f44185f0a17c6dac3698179)
checkpoint. Put its Transformers F32 `model.safetensors` (2,519,855,456 bytes)
in a **different directory**. Supply the trusted SHA-256 as 64 hex digits
(`model.safetensors` → `lfs.sha256` in the [revision metadata](https://huggingface.co/api/models/neuphonic/neucodec/revision/a940021324df13a07f44185f0a17c6dac3698179?blobs=true)).
Do not derive trust from an unchecked local file. No ONNX, `pytorch_model.bin`,
substitute codec or automatic fallback to codes.

The built-in metropolitan French rules are approximate. Spell out numbers
and abbreviations. For names, homographs or different prosody, pass `--ipa`
and supply **both** texts as UTF-8 IPA. Defaults: `--precision q8` (`f32` for
original weights), `--seed 42`, `--temperature 1` (0 is greedy), `--max-tokens 512`,
`--threads 1` (1–8). `--bench` emits one JSON record on stderr.

For PCM only, add `--first-chunk-ms 160` to request 160 ms of audio on the
first pull. Choose 20–500 ms in 20 ms steps. The default first stride and all
later strides are 500 ms. The decoder still uses 100 ms of lookahead and a
40 ms triangular overlap. At EOF the last pull emits the entire remaining
tail, which can be shorter or longer than the stride. Moving the boundaries
changes the bidirectional decoder's context and can change PCM, not the token
sequence. Supply the full text up front; chunk duration is not a latency or
real-time playback guarantee.

In PCM mode `--bench` adds `pcm_chunks`, `audio_ms` and `rtf` (synthesis
time excluding model load divided by audio duration). `cold_to_first_pcm_ms`
includes model load and the first write. With multiple chunks it reports
`gap_p50_ms`, `gap_p95_ms` and `gap_max_ms` between deliveries, plus
`sustained_samples_per_second` for samples after the first chunk when the
elapsed time is positive. Delivery times include output sink backpressure.

```zig
const n = speech.nano;
var model = try n.Model.init(a, io, nano_dir);
defer model.deinit();
var codec = try n.codec.Model.init(a, io, codec_dir, digest);
defer codec.deinit();
const tokens = try n.Stream.init(a, &model, .{
    .reference_ipa = reference_ipa, .text_ipa = text_ipa, .codes = codes,
});
defer tokens.deinit();
const decoder = try n.codec.Decoder.init(a, &codec, null);
defer decoder.deinit();
const audio = try n.PcmStream.init(a, tokens, decoder, codes);
defer audio.deinit();
while (try audio.next()) |pcm| try sink.writeSamples(pcm);
```

Use open `std.Io.Dir` values and a `[32]u8` digest. `n.french.phonemize(text,
buffer)` returns IPA in caller storage; use separate buffers. `PcmStream`
borrows the token stream and decoder exclusively and copies reference history
at init. It emits 480 samples per generated code, normally 25 codes per pull.
For codes alone, omit codec, decoder and audio and pull `try tokens.next()`.

For a shorter first stride, replace `n.PcmStream.init(...)` with
`n.PcmStream.initWithOptions(a, tokens, decoder, codes, .{ .first_chunk_ms = 160 })`.
For successive utterances, keep both models, the decoder, token stream and
any worker pool resident. Join all pulls and `cancel()` callers, deinitialize
`audio`, then call `try tokens.restart(req)` and create a new `PcmStream`
with the new request's reference codes. Only the exact shared prefix of
already committed prompt tokens is reused. The target text precedes the
reference codes, so changing it prevents reuse of the whole reference.

## Optional model tests and benchmarks

Set only the variables for assets you have, using absolute paths. Unset
variables skip the corresponding model tests. `HOME_OWW_DIR` needs all six
heads for `test`; `test-speech-models` needs only Alexa plus the shared files,
Amelia and the upstream [alexa_test.wav](https://github.com/dscripka/openWakeWord/tree/v0.5.1/tests/data).

```sh
export HOME_LFM3_BACKBONE="$LFM/LFM3-Omni-2B-Q4_0.gguf"
export HOME_LFM3_MMPROJ="$LFM/mmproj-LFM3-Omni-2B-Q4_0.gguf"
export HOME_LFM3_TOKENIZER="$LFM/tokenizer.json"
export HOME_SILERO_VAD="$VAD" HOME_OWW_DIR="$OWW" HOME_NEUTTS_NANO="$NANO"
zig build test -Doptimize=ReleaseFast
zig build test-speech-models -Doptimize=ReleaseFast -- "$MINI" "$AMELIA" "$OWW" "$ALEXA_WAV"
zig-out/bin/audio-bench "$OWW" "$VAD"
zig build bench-omni -Doptimize=ReleaseFast -- --threads 4 --warmup 1 --iterations 3 --json
```

Verify GGUFs before benchmarking. `omni-bench --help` lists stages and flags;
unset files skip dependent stages. `audio-bench` times synthetic inputs.
Neither synthetic timing nor Nano token tests validate real NeuCodec audio.

Linux `omni-bench` links dynamic libc for optional device loaders. Static CPU
binaries cannot use them. `--gpu` requires Vulkan; `--gpu-software` explicitly
permits a software ICD. For Hexagon V75 only, add `-Dhexagon=true` to the
Omni build: the separate C skeleton needs Hexagon Clang (`CLANG`) with HVX128
and HMX. Set `DSP_LIBRARY_PATH` to the trusted directory containing the matching
`libhome_omni_skel.so`; the host needs FastRPC and cDSP access. Choose `--hexagon`
or `--hexagon-int8` (W8A8 text prefill, 8 MiB VTCM), not both. `omni-pack
input.gguf output.hmx` makes an optional prepack, not a GGUF replacement.
Explicit device or pack failures do not silently switch to another backend.

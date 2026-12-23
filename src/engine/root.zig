pub const tensor = @import("tensor.zig");
pub const gguf = @import("gguf.zig");
pub const arena = @import("arena.zig");
pub const threadpool = @import("threadpool.zig");
pub const quant = @import("quant.zig");
pub const kernels = @import("kernels.zig");
pub const ops = @import("ops.zig");
pub const tokenizer = @import("tokenizer.zig");
pub const lfm3_text = @import("lfm3_text.zig");
pub const mel = @import("mel.zig");
pub const lfm3_audio = @import("lfm3_audio.zig");
pub const lfm3_depth = @import("lfm3_depth.zig");
pub const liquid_codec = @import("liquid_codec.zig");
pub const lfm3_speech = @import("lfm3_speech.zig");
pub const silero_vad = @import("silero_vad.zig");
pub const vad_stream = @import("vad_stream.zig");
pub const manifest = @import("manifest.zig");

test {
    _ = tensor;
    _ = gguf; // Registers gguf_tests.zig.
    _ = arena;
    _ = threadpool;
    _ = quant;
    _ = kernels;
    _ = ops;
    _ = tokenizer;
    _ = lfm3_text;
    _ = mel;
    _ = lfm3_audio;
    _ = lfm3_depth;
    _ = liquid_codec;
    _ = lfm3_speech;
    _ = silero_vad;
    _ = vad_stream;
    _ = manifest;
}

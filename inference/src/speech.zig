//! CPU speech inference. Callers own the audio source and sink.
pub const threadpool = @import("threadpool.zig");
pub const silero_vad = @import("silero_vad.zig");
pub const vad_stream = @import("vad_stream.zig");
pub const utterance = @import("utterance.zig");
pub const nano = @import("nano.zig");
pub const neutts = @import("neutts.zig");
pub const openwakeword = @import("openwakeword.zig");

test {
    _ = silero_vad;
    _ = vad_stream;
    _ = utterance;
    _ = neutts;
    _ = openwakeword;
    _ = nano;
    _ = nano.safetensors;
    _ = nano.french;
    _ = nano.istft;
    _ = nano.codec;
    _ = @import("nano/pcm.zig");
    _ = @import("nano/matrix.zig");
    _ = @import("nano/llama.zig");
    _ = @import("nano/tokenizer.zig");
    _ = @import("safetensors_test.zig");
    _ = @import("french_test.zig");
    _ = @import("istft_test.zig");
    _ = @import("nano_test.zig");
}

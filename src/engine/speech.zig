//! Local speech inference. Both engines use the CPU and need only Zig's
//! standard library; the caller owns the audio source and sink.
pub const neutts = @import("neutts.zig");
pub const openwakeword = @import("openwakeword.zig");

test {
    _ = neutts;
    _ = openwakeword;
}

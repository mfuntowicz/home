pub const lfm3 = @import("lfm3.zig");
pub const speech = @import("speech.zig");

pub const tensor = @import("tensor.zig");
pub const gguf = @import("gguf.zig");
pub const arena = @import("arena.zig");
pub const cpu_topology = @import("cpu_topology.zig");
pub const cpu_dot = @import("cpu_dot.zig");
pub const threadpool = @import("threadpool.zig");
pub const quant = @import("quant.zig");
pub const kernels = @import("kernels.zig");
pub const vulkan = @import("vulkan/backend.zig");
pub const ops = @import("ops.zig");
pub const tokenizer = @import("tokenizer.zig");
pub const chat_templates = @import("chat_templates.zig");
pub const lfm3_omni_config = @import("lfm3_omni_config.zig");
pub const lfm3_text = @import("lfm3_text.zig");
pub const mel = @import("mel.zig");
pub const lfm3_audio = @import("lfm3_audio.zig");
pub const lfm3_depth = @import("lfm3_depth.zig");
pub const liquid_codec = @import("liquid_codec.zig");
pub const lfm3_speech = @import("lfm3_speech.zig");
pub const omni_prompt = @import("omni_prompt.zig");
pub const manifest = @import("manifest.zig");

test {
    // The standalone speech test root owns the CPU speech families.
    _ = lfm3;
    _ = tensor;
    _ = gguf; // Registers gguf_tests.zig.
    _ = arena;
    _ = cpu_topology;
    _ = cpu_dot;
    _ = threadpool;
    _ = quant;
    _ = @import("cpu_dot_test.zig");
    _ = kernels;
    _ = kernels.hexagon;
    _ = @import("hexagon/fastrpc.zig");
    _ = @import("hexagon/session.zig");
    _ = @import("omni_packing_test.zig");
    _ = @import("omni_image_test.zig");
    _ = @import("omni_wire_test.zig");
    _ = vulkan;
    _ = ops;
    _ = tokenizer;
    _ = chat_templates;
    _ = lfm3_omni_config;
    _ = lfm3_text;
    _ = mel;
    _ = lfm3_audio;
    _ = lfm3_depth;
    _ = liquid_codec;
    _ = lfm3_speech;
    _ = omni_prompt;
    _ = manifest;
}

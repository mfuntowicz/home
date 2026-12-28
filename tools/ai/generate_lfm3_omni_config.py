#!/usr/bin/env python3
"""Regenerate the LFM3-Omni voice graph offline (Python 3.11+, stdlib only).

    python3 tools/ai/generate_lfm3_omni_config.py ~/.local/share/home/ai-models/lfm3-omni \
        --output inference/src/lfm3_omni_config.zig

Inputs under that directory: base/config.json, backbone/LFM3-Omni-2B-Q{4,8}_0.gguf
and mmproj/mmproj-LFM3-Omni-2B-Q{4,8}_0.gguf. Names, byte counts and SHA-256 are pinned by
inference/config/ai/g0-manifest.json. No weights or JSON are shipped in the graph.
"""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import struct


MANIFEST = Path(__file__).resolve().parents[2] / "inference/config/ai/g0-manifest.json"


@contextmanager
def open_pin(root, part, pin):
    path = root / part / pin["name"]
    with path.open("rb") as source:
        if (path.stat().st_size != pin["size_bytes"] or
                hashlib.file_digest(source, "sha256").hexdigest() != pin["sha256"]):
            raise ValueError(f"{path}: expected size and SHA-256 from {MANIFEST}")
        source.seek(0)
        yield source


def read_gguf(source):
    """The version-3, little-endian directory in the pinned releases only."""
    def scalar(fmt):
        return struct.unpack("<" + fmt, source.read(struct.calcsize("<" + fmt)))[0]

    def string():
        return source.read(scalar("Q"))

    def value(kind):
        if kind == 8:
            return string()
        if kind == 9:
            item, count = scalar("I"), scalar("Q")
            return [value(item) for _ in range(count)]
        return scalar("BbHhIif?xxQqd"[kind])

    if source.read(4) != b"GGUF" or scalar("I") != 3:
        raise ValueError("expected GGUF v3")
    tensors, fields = scalar("Q"), scalar("Q")
    metadata = {}
    for _ in range(fields):
        key = string().decode()
        kind = scalar("I")
        if kind == 9 and key not in ("tokenizer.ggml.tokens", "lfm3.attention.head_count_kv", "lfm3.attention.sliding_window_pattern"):
            item, count = scalar("I"), scalar("Q")
            if item == 8:
                for _ in range(count):
                    source.seek(scalar("Q"), 1)
            else:
                source.seek(struct.calcsize("<" + "BbHhIif?xxQqd"[item]) * count, 1)
        else:
            metadata[key] = value(kind)
    directory = {}
    for _ in range(tensors):
        name = string().decode()
        dims = tuple(scalar("Q") for _ in range(scalar("I")))
        directory[name] = (dims, scalar("I"))
        scalar("Q")  # data offset
    return metadata, directory


def same(label, a, b):
    if a != b:
        raise ValueError(f"{label}: inputs disagree")
    return a


def directory(root, pins, part):
    with open_pin(root, part, pins["q4_0"][part]) as src:
        q4_meta, q4 = read_gguf(src)
    with open_pin(root, part, pins["q8_0"][part]) as src:
        meta, q8 = read_gguf(src)
    for key, value in meta.items():
        if key.startswith(("lfm3.", "clip.audio.", "clip.gen.audio.", "tokenizer.ggml.", "general.quantization_version")):
            same(key, q4_meta[key], value)
    same(part, q4.keys(), q8.keys())
    # GGML tensor IDs, not general.file_type. Q4 uses Q6_K for the tied table.
    storage = {(0, 0): "fixed", (2, 8): "preset", (14, 8): "tied"}
    weights = {}
    for key, (dims, dtype) in q8.items():
        if part == "mmproj" and not key.startswith(("a.", "mm.a.")):
            continue  # vision
        same(key, q4[key][0], dims)
        weights[key] = dims, storage[q4[key][1], dtype]
    return meta, weights, q4_meta["general.file_type"]


def transformer(cfg, meta, prefix):
    ffn = cfg["intermediate_size"]
    if cfg.get("block_auto_adjust_ff_dim"):
        # LFM2 encoder: gated FFN uses 2/3 of the raw size, rounded up.
        multiple = cfg["block_multiple_of"]
        ffn = int((2 * ffn // 3) * cfg["block_ffn_dim_multiplier"])
        ffn = (ffn + multiple - 1) // multiple * multiple
    heads = cfg["num_attention_heads"]
    width = cfg["hidden_size"]
    eps = cfg["norm_eps"]
    eps_key = "attention.layer_norm_rms_epsilon" if prefix == "lfm3." else "attention.layer_norm_epsilon"
    same(eps_key, struct.pack("<f", eps), struct.pack("<f", meta[prefix + eps_key]))
    kv = cfg["num_key_value_heads"]
    if prefix != "lfm3.":
        same(prefix, kv, meta[prefix + "attention.head_count_kv"])
    return dict(block_count=same(prefix, cfg["num_hidden_layers"], meta[prefix + "block_count"]),
                width=same(prefix, width, meta[prefix + "embedding_length"]),
                ffn_width=same(prefix, ffn, meta[prefix + "feed_forward_length"]),
                heads=same(prefix, heads, meta[prefix + "attention.head_count"]),
                kv_heads=kv, head_dim=cfg.get("head_dim", width // heads), norm_eps=eps)


def array(values, kind="usize"):
    return "[_]" + kind + "{ " + ", ".join(map(str, values)) + " }"


def declarations(fields, indent="    "):
    return "".join(f"{indent}pub const {key} = {str(value).lower() if isinstance(value, bool) else value};\n"
                   for key, value in fields.items())


def recipes(weights, axes):
    """Share block recipes, retaining GGUF dimension order and storage class."""
    def shape(key):
        dims, _ = weights[key]
        if key == "attn_gate.weight":  # depth head count equals its head width
            names = ["width", "heads"]
        elif key.startswith("a.conv1d.") and dims[0] != 1:
            names = ["kernel_size", "kernel_size", "1", "channels"]
        else:
            names = [axes[d] for d in dims]
        return "&.{" + names[0] + "}" if len(names) == 1 else "&.{ " + ", ".join(names) + " }"

    result = []
    for key, (_, storage) in sorted(weights.items()):
        if key.endswith(".bias"):
            continue
        base = key.removesuffix(".weight")
        field = base.replace(".", "_")
        bias = base + ".bias"
        if bias in weights:
            same(bias, weights[bias][1], "fixed")
            expr = f'affine("{base}", {shape(key)}, {shape(bias)}, .{storage})'
        else:
            expr = f'tensor("{key}", {shape(key)}, .{storage})'
        result.append(f"        .{field} = {expr},")
    return "\n".join(result)


def stage(name, params, layers, data, prefix, axes, *, root="", extra=""):
    width, dim = params["width"], params["head_dim"]
    axes.update({1: "1", width: "width", dim: "head_dim", params["ffn_width"]: "ffn_width",
                 dim * params["kv_heads"]: "kv_width", width * 3: "conv_width"})
    params["kv_width"] = "kv_heads * head_dim"
    if "taps" in params:
        axes[params["taps"]] = "taps"
        params["conv_width"] = "3 * width"
    params["layers"] = array(("." + op for op in layers), "LayerKind")
    params["conv_count"] = "countConv(&layers)"
    params["attention_count"] = "layers.len - conv_count"
    if root:
        params["prefix"] = json.dumps(root)
    params["block_prefix"] = json.dumps(prefix.removeprefix(root))
    block, rest = {}, {}
    groups = [{} for _ in layers]
    for key, info in data.items():
        if not key.startswith(prefix):
            rest[key.removeprefix(root)] = info
            continue
        index, leaf = key.removeprefix(prefix).split(".", 1)
        groups[int(index)][leaf] = info
        same(key, block.setdefault(leaf, info), info)
    if "attn_gate.weight" in block:
        same(name, block["attn_gate.weight"][0], (width, params["heads"]))
    by_op = {}
    for op, group in zip(layers, groups):
        same(name, group, by_op.setdefault(op, group))
        same(name, "attn_q.weight" in group, op != "conv")
    return (f"pub const {name} = struct {{\n" + declarations(params) + extra +
            "    pub const block = .{\n" + recipes(block, axes) + "\n    };\n" +
            "    pub const weights = .{\n" + recipes(rest, axes) + "\n    };\n};\n\n")


TYPES = '''const DataType = @import("tensor.zig").DataType;
const gguf = @import("gguf.zig");
const std = @import("std");

pub const graph = .{ .text = Text, .audio = Audio, .depth = Depth, .codec = Codec };
pub const LayerKind = enum { conv, full, sliding, bidirectional };
pub const rope_layout = .rotate_half;
pub const activation_type = f32;

fn countConv(layers: []const LayerKind) usize {
    var count: usize = 0;
    for (layers) |op| count += @intFromBool(op == .conv);
    return count;
}

/// GGUF order: contiguous input dimension first. Append block_prefix + N + "." to the subgraph prefix for layers.
pub const Tensor = struct {
    name: []const u8,
    dims: []const u64,
    storage: Storage,

    pub fn dtype(self: Tensor, preset: DataType) DataType {
        return switch (self.storage) {
            .fixed => .F32,
            .preset => preset,
            .tied => if (preset == .Q4_0) .Q6_K else preset,
        };
    }
};

pub const Storage = enum { fixed, preset, tied };
pub const Affine = struct { weight: Tensor, bias: Tensor };

pub fn tensor(comptime name: []const u8, comptime dims: []const u64, comptime storage: Storage) Tensor {
    comptime {
        if (dims.len == 0 or dims.len > 4) @compileError("invalid tensor rank: " ++ name);
        for (dims) |dim| if (dim == 0) @compileError("empty tensor: " ++ name);
        if ((storage == .preset and dims[0] % 32 != 0) or (storage == .tied and dims[0] % 256 != 0))
            @compileError("incomplete quantization block: " ++ name);
    }
    return .{ .name = name, .dims = dims, .storage = storage };
}

fn affine(comptime base: []const u8, comptime dims: []const u64, comptime bias: []const u64, comptime storage: Storage) Affine {
    if (dims[dims.len - 1] != bias[bias.len - 1]) @compileError("wrong bias shape: " ++ base);
    return .{ .weight = tensor(base ++ ".weight", dims, storage), .bias = tensor(base ++ ".bias", bias, .fixed) };
}

/// Verify mapped weights, never infer graph geometry from a loaded file.
pub fn validateHeader(file: *const gguf.Model, required: []const gguf.Entry) error{InvalidMetadata}!DataType {
    for (required) |entry| {
        const value = file.metadata(entry.key) orelse return error.InvalidMetadata;
        const matches = switch (entry.value) {
            .string => |s| value == .string and std.mem.eql(u8, value.string, s),
            .boolean => |b| value == .boolean and value.boolean == b,
            .uint32 => |n| value == .uint32 and value.uint32 == n,
            .float32 => |x| value == .float32 and value.float32 == x,
            else => unreachable,
        };
        if (!matches) return error.InvalidMetadata;
    }
    const preset = file.metadata("general.file_type") orelse return error.InvalidMetadata;
    if (preset != .uint32) return error.InvalidMetadata;
    if (preset.uint32 == 0) return .F32;
    const version = file.metadata("general.quantization_version") orelse return error.InvalidMetadata;
    if (version != .uint32 or version.uint32 != quantization_version) return error.InvalidMetadata;
    // GGUF file presets and GGML tensor dtypes are different namespaces.
    return switch (preset.uint32) {
        q4_file_type => .Q4_0,
        q8_file_type => .Q8_0,
        else => error.InvalidMetadata,
    };
}

'''

VALIDATION = '''comptime {
    @setEvalBranchQuota(10_000);
    for (.{ Text, Audio, Depth, Codec }) |g| {
        if (g.width == 0 or g.ffn_width == 0 or g.head_dim == 0 or g.heads == 0 or g.kv_heads == 0 or
            g.width != g.heads * g.head_dim or g.heads % g.kv_heads != 0 or g.head_dim % 2 != 0)
            @compileError("invalid grouped attention geometry");
        if (g.block_count == 0 or g.layers.len != g.block_count or g.attention_count == 0)
            @compileError("invalid layer plan");
        if (g.norm_eps != 1e-5 or g.rope_theta <= 0) @compileError("incompatible RMSNorm or RoPE");
        if (g != Depth) {
            if (g.taps < 2 or g.window == 0) @compileError("invalid streaming history");
        }
        for (g.layers) |op| switch (op) {
            .conv => if (g == Depth) @compileError("depth has no convolution"),
            .full => if (g != Text) @compileError("unexpected full causal attention"),
            .sliding => if (g == Depth) @compileError("invalid attention window"),
            .bidirectional => if (g != Depth) @compileError("noncausal streaming layer"),
        };
    }
    if (!Text.tied_embeddings or !Text.sandwich_norm or Audio.sandwich_norm or Depth.sandwich_norm or !Codec.sandwich_norm)
        @compileError("incompatible embedding or normalization recipe");
    if (Text.max_seq == 0 or Text.max_seq > Text.context_length or Text.window > Text.context_length or
        Text.active_pairs == 0 or Text.active_pairs > Text.pairs or Text.sliding_theta <= 0)
        @compileError("invalid text context or rotary pairs");
    for (@typeInfo(@TypeOf(Text.tokens)).@"struct".field_names) |key| {
        if (@field(Text.tokens, key) >= Text.vocab_size) @compileError("invalid token: " ++ key);
    }
    if (Audio.embedding_length != Text.width or Depth.embedding_length != Text.width or
        Audio.kernel_size != 3 or Audio.stride != 2 or Audio.mel_bins % Audio.downsample != 0)
        @compileError("incompatible speech frontend or language projection");
    if (Depth.codebooks == 0 or Depth.max_positions != Depth.codebooks or Depth.vocab_size != Depth.eos_code + 1)
        @compileError("invalid depth positions or EOS");
    var revealed: usize = 0;
    for (Depth.maskgit_schedule) |n| {
        if (n == 0) @compileError("empty MaskGIT pass");
        revealed += n;
    }
    if (revealed != Depth.codebooks) @compileError("MaskGIT must reveal every codebook exactly once");
    var codes: usize = 1;
    for (Codec.fsq_levels) |n| {
        if (n < 2) @compileError("invalid FSQ level");
        codes *= n;
    }
    if (codes != Codec.eos_code or Codec.codebooks != Depth.codebooks or Codec.eos_code != Depth.eos_code)
        @compileError("FSQ table and audio vocabulary disagree");
    if (Codec.sample_rate_hz == 0 or Codec.hop_size == 0 or Codec.hop_size >= Codec.n_fft or
        (Codec.n_fft - Codec.hop_size) % 2 != 0 or Codec.polar_width != 2 * Codec.bins or
        Codec.tail_samples >= Codec.samples_per_frame or Codec.first_frame_samples + Codec.tail_samples != Codec.samples_per_frame)
        @compileError("invalid codec overlap or polar output");
}
'''


def generate(root):
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    pins = manifest["lfm3_omni"]
    base, gguf = pins["base"], pins["gguf"]
    with open_pin(root, "base", base["config"]) as source:
        cfg = json.load(source)
    bm, backbone, q4 = directory(root, gguf, "backbone")
    mm, proj, q4_proj = directory(root, gguf, "mmproj")
    result = "//! Generated by tools/ai/generate_lfm3_omni_config.py. Do not edit.\n"
    for pin in (base["config"], *gguf["q4_0"].values(), *gguf["q8_0"].values()):
        result += f'//! {pin["name"]} SHA-256 {pin["sha256"]}\n'
    result += f'//! LiquidCodec and stride conventions: llama.cpp {manifest["llama_cpp"]["revision"]}.\n'
    result += TYPES + declarations(dict(
        q4_file_type=same("file_type", q4, q4_proj),
        q8_file_type=same("file_type", bm["general.file_type"], mm["general.file_type"]),
        quantization_version=same("version", bm["general.quantization_version"], mm["general.quantization_version"]),
    ), "") + "\n"

    t = cfg["text_config"]
    text = transformer(t, bm, "lfm3.")
    layers = [kind.removesuffix("_attention") for kind in t["layer_types"]]
    same("KV pattern", [0 if op == "conv" else text["kv_heads"] for op in layers], bm["lfm3.attention.head_count_kv"])
    same("SWA pattern", [op == "sliding" for op in layers], bm["lfm3.attention.sliding_window_pattern"])
    vocab = bm["tokenizer.ggml.tokens"]
    tokens = {key.removesuffix("_token_id"): value for source in (t, cfg) for key, value in source.items()
              if key.endswith("_token_id")}
    for key in ("bos", "eos", "pad"):
        label = "padding" if key == "pad" else key
        same(key, tokens[key], bm[f"tokenizer.ggml.{label}_token_id"])
    for key in ("im_start", "im_end", "vision_start", "vision_end", "text_start", "mixed_end"):
        tokens[key] = vocab.index(f"<|{key}|>".encode())
    token_fields = "    pub const tokens = .{\n" + "".join(f"        .{k} = {v},\n" for k, v in tokens.items()) + "    };\n"
    full = t["rope_parameters"]["full_attention"]
    text.update(context_length=same("context", t["max_position_embeddings"], bm["lfm3.context_length"]),
                max_seq=32768,  # 32K local turn budget (input plus output), not the training context.
                vocab_size=same("vocab", t["vocab_size"], len(vocab)),
                window=same("SWA", t["sliding_window"], bm["lfm3.attention.sliding_window"]),
                taps=same("taps", t["conv_L_cache"], bm["lfm3.shortconv.l_cache"]),
                rope_theta=same("theta", full["rope_theta"], bm["lfm3.rope.freq_base"]),
                sliding_theta=same("SWA theta", t["rope_parameters"]["sliding_attention"]["rope_theta"], bm["lfm3.rope.freq_base_swa"]),
                pairs="head_dim / 2", partial_rotary_factor=full["partial_rotary_factor"],
                active_pairs="@as(usize, @intFromFloat(@as(comptime_float, pairs) * partial_rotary_factor))",
                masked_rope_factor="1e30",
                sandwich_norm=t["use_sandwich_norm"], tied_embeddings=t["tie_word_embeddings"],
                interleaved_n_audio=cfg["interleaved_n_audio"], interleaved_n_text=cfg["interleaved_n_text"])
    result += stage("Text", text, layers, backbone, "blk.",
                    {len(vocab): "vocab_size", t["head_dim"] // 2: "pairs"}, extra=token_fields)

    enc = cfg["audio_encoder_config"]
    a = enc["text_config"]
    audio = transformer(a, mm, "clip.audio.")
    # The outer encoder window also applies to HF's 'full_attention' blocks.
    layers = [{"conv": "conv", "full_attention": "sliding"}[op] for op in a["layer_types"]]
    kernel, _, _, channels = proj["a.conv1d.0.weight"][0]
    audio.update(raw_ffn_width=a["intermediate_size"], taps=a["conv_L_cache"], rope_theta=a["rope_parameters"]["rope_theta"], sandwich_norm=False,
                 window=same("window", enc["sliding_window"], mm["clip.audio.window_size"]),
                 mel_bins=same("mel", enc["num_mel_bins"], mm["clip.audio.num_mel_bins"]),
                 channels=same("channels", enc["conv_channels"], channels), kernel_size=kernel, stride=2,
                 strides="[_]usize{ stride, stride * stride, stride * stride * stride }",
                 downsample="strides[strides.len - 1]", flat_size="channels * (mel_bins / downsample)",
                 max_frames="Text.max_seq * downsample", embedding_length=mm["clip.audio.projection_dim"],
                 projector_eps="norm_eps")  # The top-level HF projector config is for vision.
    weights = {k: v for k, v in proj.items() if not k.startswith("a.gen.")}
    result += stage("Audio", audio, layers, weights, "a.blk.", {
        channels: "channels", proj["a.pre_encode.out.weight"][0][0]: "flat_size",
        audio["embedding_length"]: "embedding_length"})

    d = cfg["depth_config"]
    depth = transformer(d, mm, "clip.gen.audio.")
    layers = [{"full_attention": "bidirectional"}[op] for op in d["layer_types"]]
    books, size = cfg["num_codebooks"], cfg["codebook_size"]
    depth.update(rope_theta=d["rope_parameters"]["full_attention"]["rope_theta"], sandwich_norm=d["use_sandwich_norm"],
                 embedding_length=mm["clip.gen.audio.projection_dim"], max_positions=d["max_position_embeddings"],
                 codebooks=books, vocab_size=size, eos_code=cfg["audio_eos_code"], maskgit_schedule=array(cfg["maskgit_schedule"]),
                 temperature=format(mm["clip.gen.audio.sampling.temp"], ".7g"),
                 repeat_penalty=format(mm["clip.gen.audio.sampling.penalty_repeat"], ".7g"),
                 repeat_window=mm["clip.gen.audio.sampling.penalty_last_n"])
    weights = {k: v for k, v in proj.items() if k.startswith("a.gen.code.")}
    result += stage("Depth", depth, layers, weights, "a.gen.code.blk.", {
        books: "codebooks", size: "vocab_size", depth["embedding_length"]: "embedding_length",
        books * size: "codebooks * vocab_size", books * depth["width"]: "codebooks * width"}, root="a.gen.code.")

    # LiquidCodec is absent from config.json. The directory determines the
    # decoder shapes, not clip.gen.audio.* (which describes the depth model).
    weights = {k.removeprefix("a.gen.wav."): v for k, v in proj.items() if k.startswith("a.gen.wav.")}
    dims = {k: v[0] for k, v in weights.items()}
    blocks = sum(name.endswith(".ln1.weight") for name in dims)
    layers = ["conv" if f"tfm.blk.{i}.conv_dw.weight" in dims else "sliding" for i in range(blocks)]
    attn = f'tfm.blk.{layers.index("sliding")}.'
    dim = dims[attn + "attn_q_norm.weight"][0]
    levels, eos = dims["quant.first.codebook.weight"]
    fsq_width, quant = dims["quant.first.out_proj.weight"]
    width, polar = dims["tfm.out_proj.weight"]
    codec = dict(block_count=blocks, width=width, ffn_width=dims["tfm.blk.0.ffn_up.weight"][1],
                 heads=width // dim, kv_heads=dims[attn + "attn_k.weight"][1] // dim, head_dim=dim,
                 taps=dims["tfm.blk.0.conv_dw.weight"][0], window=30, norm_eps=1e-5, rope_theta=1e6,
                 sandwich_norm=True, fsq_levels=array([8, 7, 6, 6]), codebooks=fsq_width // levels,
                 fsq_width="fsq_levels.len * codebooks", quant_width=quant, eos_code=eos,
                 sample_rate_hz=24000, polar_width=polar, n_fft="polar_width - 2", bins="n_fft / 2 + 1",
                 hop_size=320, frame_stack=6, max_frames="Text.max_seq", samples_per_frame="frame_stack * hop_size",
                 tail_samples="(n_fft - hop_size) / 2", first_frame_samples="samples_per_frame - tail_samples")
    result += stage("Codec", codec, layers, weights, "tfm.blk.", {
        levels: "fsq_levels.len", eos: "eos_code", fsq_width: "fsq_width", quant: "quant_width", polar: "polar_width"},
        root="a.gen.wav.")
    return result + VALIDATION


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = generate(args.root)
    if args.output:
        args.output.write_text(result, encoding="utf-8")
    else:
        print(result, end="")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Convert the pinned Silero VAD v6.3 16 kHz branch offline (Python 3.11+).

    python3 tools/ai/convert_silero_vad.py --input silero_vad.onnx \
        --output silero_vad_v6.3_16k.gguf

Requires onnx and numpy only at conversion time. Supply a new output path;
never rewrite a model that could be mapped by a running engine.
"""

import argparse
import hashlib
import json
import math
from pathlib import Path
import struct

import numpy as np
import onnx


PIN = Path(__file__).resolve().parents[2] / "inference/config/ai/silero-vad.json"
ALIGNMENT = 32
METADATA = {
    "general.architecture": "silero_vad",
    "general.name": "silero_vad_v6.3_16k",
    "general.file_type": 0,
    "general.alignment": ALIGNMENT,
    "silero_vad.sample_rate": 16000,
    "silero_vad.chunk_samples": 512,
    "silero_vad.state_size": 128,
    "silero_vad.version": "6.3",
}

# GGUF name, ONNX name below 16k/, ONNX shape. Order fixes the GGUF layout.
TENSORS = (
    ("stft.basis", "stft.forward_basis_buffer", (258, 1, 256)),
    ("encoder.0.weight", "encoder.0.reparam_conv.weight", (128, 129, 3)),
    ("encoder.0.bias", "encoder.0.reparam_conv.bias", (128,)),
    ("encoder.1.weight", "encoder.1.reparam_conv.weight", (64, 128, 3)),
    ("encoder.1.bias", "encoder.1.reparam_conv.bias", (64,)),
    ("encoder.2.weight", "encoder.2.reparam_conv.weight", (64, 64, 3)),
    ("encoder.2.bias", "encoder.2.reparam_conv.bias", (64,)),
    ("encoder.3.weight", "encoder.3.reparam_conv.weight", (128, 64, 3)),
    ("encoder.3.bias", "encoder.3.reparam_conv.bias", (128,)),
    ("decoder.rnn.weight_ih", "decoder.rnn.weight_ih", (512, 128)),
    ("decoder.rnn.weight_hh", "decoder.rnn.weight_hh", (512, 128)),
    ("decoder.rnn.bias_ih", "decoder.rnn.bias_ih", (512,)),
    ("decoder.rnn.bias_hh", "decoder.rnn.bias_hh", (512,)),
    ("decoder.linear.weight", "decoder.decoder.2.weight", (1, 128, 1)),
    ("decoder.linear.bias", "decoder.decoder.2.bias", (1,)),
)


def weights(path: Path):
    pin = json.loads(PIN.read_text(encoding="utf-8"))["onnx"]
    with path.open("rb") as source:
        data = source.read(pin["size_bytes"] + 1)
    if len(data) != pin["size_bytes"] or hashlib.sha256(data).hexdigest() != pin["sha256"]:
        raise ValueError("input does not match the pinned Silero VAD v6.3 ONNX size and SHA-256")
    model = onnx.load_model_from_string(data)
    branches = [
        attr.g for node in model.graph.node if node.op_type == "If"
        for attr in node.attribute if attr.name == "then_branch"
    ]
    if len(branches) != 1 or branches[0].name != "16k/branch":
        raise ValueError("expected one 16 kHz then_branch")
    tensors = {t.name: t for t in branches[0].initializer}
    if len(branches[0].initializer) != len(TENSORS) or tensors.keys() != {"16k/" + key for _, key, _ in TENSORS}:
        raise ValueError("unexpected 16 kHz initializer directory")
    for name, key, shape in TENSORS:
        tensor = tensors["16k/" + key]
        if tensor.data_type != onnx.TensorProto.FLOAT or tuple(tensor.dims) != shape:
            raise ValueError(f"{tensor.name}: expected F32 {shape}")
        raw = tensor.raw_data
        if len(raw) != 4 * math.prod(shape) or not np.isfinite(np.frombuffer(raw, dtype="<f4")).all():
            raise ValueError(f"{tensor.name}: invalid F32 data")
        # The head is a width-one Conv1d. Drop only the singleton tap axis;
        # every tensor retains the original little-endian, row-major bytes.
        if name == "decoder.linear.weight":
            shape = shape[:-1]
        yield name, shape[::-1], raw


def string(value: str) -> bytes:
    data = value.encode("utf-8")
    return struct.pack("<Q", len(data)) + data


def convert(source: Path, destination: Path) -> None:
    header = bytearray(struct.pack("<4sIQQ", b"GGUF", 3, len(TENSORS), len(METADATA)))
    for key, value in METADATA.items():
        header += string(key)
        if isinstance(value, str):
            header += struct.pack("<I", 8) + string(value)  # GGUF_TYPE_STRING
        else:
            header += struct.pack("<II", 4, value)  # GGUF_TYPE_UINT32

    blocks = []
    offset = 0
    for name, dims, raw in weights(source):
        header += string(name)
        header += struct.pack(f"<I{len(dims)}QIQ", len(dims), *dims, 0, offset)  # GGML_TYPE_F32
        padding = bytes(-len(raw) % ALIGNMENT)
        blocks.extend((raw, padding))
        offset += len(raw) + len(padding)
    header += bytes(-len(header) % ALIGNMENT)
    digest = hashlib.sha256(header)
    with destination.open("xb") as output:
        output.write(header)
        for block in blocks:
            output.write(block)
            digest.update(block)
    print(f"sha256={digest.hexdigest()} size_bytes={len(header) + offset}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        convert(args.input, args.output)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()

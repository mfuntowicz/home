"""S0 host diagnostic for learned8 up * SiLU(gate), not a QF16 emulator.

Adapted from MNN, Copyright [2018] [Alibaba Group], Apache-2.0. This Python
model traces logical lanes and rounds the affine result once to IEEE half.
See docs/v75-s0-provenance.md and fixtures/v75/mnn/LICENSE.txt.
"""

from hashlib import sha256
import json
import math
from pathlib import Path
import struct


# Pin the complete source manifest, including attribution and unpadded words.
_MNN_SHA256 = "9538e88e23e1203665f2b886fb01bde0ee7a0f2abc768665d16766d63d259868"
_F16, _U16 = struct.Struct("<e"), struct.Struct("<H")
_F32, _U32 = struct.Struct("<f"), struct.Struct("<I")


def validate_provenance(mnn):
    """Verify the S0 manifest and reproduce pwl.cc's three uint32_t[32] images."""
    try:
        canonical = json.dumps(mnn, sort_keys=True, separators=(",", ":")).encode("ascii")
    except TypeError as exc:
        raise ValueError("Invalid MNN manifest") from exc
    if sha256(canonical).hexdigest() != _MNN_SHA256:
        raise ValueError("MNN provenance or learned8 table mismatch")

    words = mnn["tables"]
    images = {"index_lut": struct.pack("<16I64x", *words["index_lut"])}
    for key in ("slope", "bias"):
        images[key] = struct.pack("<8I96x", *(int(word, 16) for word in words[key]))
    return images


def _load_tables():
    directory = Path(__file__).resolve().parent / "fixtures/v75"
    mnn = json.loads((directory / "s0_silu.json").read_bytes())["mnn"]
    images = validate_provenance(mnn)
    if sha256((directory / "mnn/LICENSE.txt").read_bytes()).hexdigest() != mnn["sha256"]["LICENSE.txt"]:
        raise ValueError("MNN license mismatch")
    # Each coefficient occupies the low halfword of a little-endian word.
    coefficients = struct.Struct("<" + "e2x" * 8)
    return (struct.unpack_from("<16I", images["index_lut"]),
            coefficients.unpack_from(images["slope"]), coefficients.unpack_from(images["bias"]))


_INDEX, _SLOPE, _BIAS = _load_tables()


def _half(value):
    encoded = _F16.pack(value)
    return _U16.unpack(encoded)[0], _F16.unpack(encoded)[0]


def _narrow(value, operand, lane):
    # Midpoint above the largest finite half; ties round out of range.
    if abs(value) >= 65520:
        raise ValueError(f"HalfOverflow {operand} lane={lane}")
    return _half(value)


def backport(up, gate):
    """Trace (up16, gate16, state, segment, silu16, product16, out32) as words.

    Inputs are byte views of little-endian FP32 lanes. Reject the first bad
    lane before returning any trace, even if its activation would saturate.
    """
    for view in (up, gate):
        if not isinstance(view, memoryview) or view.ndim != 1 or view.itemsize != 1 or not view.c_contiguous:
            raise ValueError("Expected contiguous byte views")
    if not up or len(up) != len(gate) or len(up) % _F32.size:
        raise ValueError("Expected equal, nonempty FP32 inputs")

    rows = []
    lanes = zip(_F32.iter_unpack(up), _F32.iter_unpack(gate), strict=True)
    for i, ((u,), (g,)) in enumerate(lanes):
        if not math.isfinite(g):
            raise ValueError(f"NonFinite gate lane={i}")
        if not math.isfinite(u):
            raise ValueError(f"NonFinite up lane={i}")
        gate16, x = _narrow(g, "gate", i)
        up16, multiplier = _narrow(u, "up", i)
        magnitude = abs(x)
        if magnitude >= 8:
            state = segment = -1
            silu16, y = (0, 0.0) if x < 0 else (gate16, x)
        else:
            # Compress the exponent and top two fraction bits as in pwl.h.
            raw = max(0, ((gate16 & 0x7fff) >> 8) - 48)
            state = raw >> 1 if raw < 16 else raw - 8
            segment = _INDEX[state]
            silu16, y = _half(magnitude * _SLOPE[segment] + _BIAS[segment])
            if x < 0:
                silu16, y = _half(y - magnitude)

        product16, product = _narrow(multiplier * y, "product", i)
        out32 = _U32.unpack(_F32.pack(product))[0]
        rows.append((up16, gate16, state, segment, silu16, product16, out32))
    return rows

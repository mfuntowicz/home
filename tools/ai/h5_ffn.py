"""Offline H5.2F synchronous FP32 replay. Synthetic observations are not board evidence."""

import hashlib
import math
import struct
from functools import lru_cache

if __package__:
    from .h5_epilogue import _f32, _number, _span, _word
    from .h5_mapping import _MODEL, _TOKENS, _array, _expect, _identical, _record, _require, _same, _uint, _w8
    from .h5_session import _M6, _digest
else:
    from h5_epilogue import _f32, _number, _span, _word
    from h5_mapping import _MODEL, _TOKENS, _array, _expect, _identical, _record, _require, _same, _uint, _w8
    from h5_session import _M6, _digest


__all__ = ["validate_case", "validate_executor_evidence"]

_WIDTH, _HIDDEN, _GROUP = 2048, 7680, 2048
_EPSILON = _f32(1e-5)
_ROUTE = "ffn-sync-fp32"
_PRECISION = {"intermediate": "fp32", "accumulation": "fp32", "epilogue": "fp32", "explicit_dma": False}
_ORDER = ["ffn_norm", "W1", "W3", "swiglu", "W2", "post_ffn_norm", "residual_add"]
_SHAPES = {"W1": (_HIDDEN, _WIDTH), "W3": (_HIDDEN, _WIDTH), "W2": (_WIDTH, _HIDDEN)}
_NAMES = {"W1": "ffn_gate", "W3": "ffn_up", "W2": "ffn_down",
          "ffn_norm": "ffn_norm", "post_ffn_norm": "post_ffw_norm"}
_TAPS = {"u": "NormalizedInputMismatch", "g": "GateMismatch", "v": "UpMismatch", "z": "SwiGLUMismatch",
         "d": "DownMismatch", "post": "PostNormMismatch"}
_INPUTS = ("layer_input", "operator_update", "residual")
_COMMON = {"schema", "kind", "promoted", "dropped_events"}
_PACKING = {"dtype": "Q8_0", "revision": 1, "transform": 0, "scale_group": _GROUP}
_CONTRACT = {"transform": 0, "scale_group": _GROUP, "scaling": "absmax/127", "rounding": "nearest_even",
             "zero_point": 128}
_PUBLICATION = {"status": 0, "finite": True, "fenced": True}


def _envelope(record, schema):
    _record(record, "EvidenceMismatch")
    _expect(record, {"schema": schema}, "EvidenceMismatch")
    _expect(record, {"kind": "synthetic"}, "SyntheticBoardClaim")
    _expect(record, {"promoted": False}, "PromotionForbidden")
    _expect(record, {"dropped_events": 0}, "DroppedEvents")


def _tensors(layer):
    return {op: f"blk.{layer}.{name}.weight" for op, name in _NAMES.items()}


def _width(key):
    return _HIDDEN if key in ("g", "v", "z") else _WIDTH


def _rows(values, n, width, reason):
    _require(len(_array(values, reason)) == n, reason)
    for row in values:
        _require(len(_array(row, reason)) == width, reason)


def _views(views, n):
    _record(views, "MissingCapture", {*_INPUTS, *_TAPS, "out"})
    for key, view in views.items():
        width = _width(key)
        _record(view, "MissingCapture", {"shape", "strides", "extent", "dtype"})
        _expect(view, {"shape": [n, width], "dtype": "fp32"}, "InvalidView")
        _expect(view, {"strides": [4 * width, 4]}, "InvalidStride")
        _expect(view, {"extent": 4 * width * n}, "InvalidExtent")


def _norms(norms, tensors):
    _record(norms, "MissingCapture", {"ffn_norm", "post_ffn_norm"})
    result = {}
    for op, norm in norms.items():
        _record(norm, "MissingCapture", {"tensor", "epsilon", "stride", "weight"})
        _expect(norm, {"tensor": tensors[op]}, "NormBinding")
        _expect(norm, {"epsilon": _word(_EPSILON)}, "NormContract")
        _expect(norm, {"stride": 4}, "InvalidStride")
        _require(len(_array(norm["weight"], "NormContract")) == _WIDTH, "NormContract")
        result[op] = [_number(bits, "NonFiniteSource") for bits in norm["weight"]]
    return result


def _weights(matrix, tensor, m, k):
    _record(matrix, "MissingCapture", {"tensor", "shape", "strides", "extent", "scale_group", "scale_offset", "rows"})
    offset, slab, extent = _w8(m, k)
    _expect(matrix, {"tensor": tensor, "shape": [m, k]}, "WeightBinding")
    _expect(matrix, {"strides": [slab, 1024]}, "InvalidStride")
    _expect(matrix, {"extent": extent}, "InvalidExtent")
    _expect(matrix, {"scale_group": _GROUP, "scale_offset": offset}, "InvalidScale")
    # Sparse rows stand for signed reblocked bytes, not original Q8_0 blocks.
    # Each output channel must still accumulate in increasing group order.
    last = {}
    rows = []
    for row in _array(matrix["rows"], "WeightRange"):
        _record(row, "WeightRange", {"channel", "group", "dw", "codes", "sum_w"})
        c, g = row["channel"], row["group"]
        _require(type(c) is int and 0 <= c < m, "WeightRange")
        _require(type(g) is int and last.get(c, -1) < g and g * _GROUP < k, "WeightRange")
        last[c] = g
        width = min(_GROUP, k - g * _GROUP)
        dw = _number(row["dw"], "NonFiniteSource")
        _require(dw >= 0, "InvalidScale")
        seen = set()
        total = 0
        for pair in _array(row["codes"], "WeightRange"):
            _require(len(_array(pair, "WeightRange")) == 2, "WeightRange")
            index, q = pair
            _require(type(index) is int and 0 <= index < width and index not in seen, "WeightRange")
            _require(type(q) is int and -128 <= q <= 127, "WeightRange")
            _require(dw or q == 0, "InvalidScale")
            seen.add(index)
            total += q
        _expect(row, {"sum_w": total}, "WeightSumMismatch")
        rows.append((c, g, dw, row["codes"], total))
    return rows


def _projection_bindings(refs, projections, weights, tensors, n):
    for bank in (weights, refs, projections):
        _record(bank, "MissingCapture", _SHAPES.keys())
    matrices = {}
    for op, (m, k) in _SHAPES.items():
        matrices[op] = _weights(weights[op], tensors[op], m, k)
        ref = _record(refs[op], "ReferenceRoute", _M6.keys() | {"tensor", "m", "k", "n", "input_sha256",
                                                              "checked", "output"})
        _expect(ref, _M6, "ReferenceRoute")
        _expect(ref, {"tensor": tensors[op], "m": m, "k": k, "n": n}, "ReferenceBinding")
        _expect(ref, {"checked": m * n}, "ReferenceCoverage")
        _rows(ref["output"], n, m, "ReferenceCoverage")
        p = _record(projections[op], "MissingCapture", {"tensor", "pack", "contract", "checked", "partials"})
        _expect(p, {"tensor": tensors[op]}, "WeightBinding")
        _expect(p, {"checked": m * n}, "ProjectionCoverage")
        _rows(p["partials"], n, len(matrices[op]), "ProjectionCoverage")
    gate, up, down = projections["W1"], projections["W3"], projections["W2"]
    _require(down["pack"] not in (gate["pack"], up["pack"]), "UnsafePackReuse")
    if gate["pack"] == up["pack"]:
        _require(_identical(gate["contract"], up["contract"]), "UnsafePackReuse")
    for op, p in projections.items():
        slot, key = ("down", "z") if op == "W2" else ("shared", "u")
        _require(p["pack"] == slot and _identical(p["contract"], dict(_CONTRACT, input=key)),
                 "IncompatibleInputQuantization")
    return matrices


def _capture(candidate, n):
    _record(candidate, "MissingCapture", _PRECISION.keys() | _PUBLICATION.keys() | {
        "device", "route", "order", "tap", "guard_changed_bytes", "weight_changed_bytes", "packs", "projections",
        "residual_after", "output", "checked", "published_bytes"})
    _expect(candidate, dict(_PRECISION, device="cdsp", route=_ROUTE), "RouteMismatch")
    _expect(candidate, _PUBLICATION, "InvalidPublication")
    _expect(candidate, {"guard_changed_bytes": 0}, "GuardCorruption")
    _expect(candidate, {"weight_changed_bytes": 0}, "WeightMutation")
    _require(candidate["order"] == _ORDER, "BoundaryOrder")
    tap = _record(candidate["tap"], "MissingCapture", {"version", "timed", *_TAPS})
    _expect(tap, {"version": 1}, "MissingCapture")
    _expect(tap, {"timed": False}, "TimedCapture")
    for key in _TAPS:
        _rows(tap[key], n, _width(key), "MissingCapture")
    _rows(candidate["residual_after"], n, _WIDTH, "MissingCapture")
    _expect(candidate, {"checked": n * _WIDTH, "published_bytes": 4 * n * _WIDTH}, "OutputCoverage")
    _rows(candidate["output"], n, _WIDTH, "OutputCoverage")


def _residual(src):
    result = []
    for t, (x, update, r) in enumerate(zip(src["layer_input"], src["operator_update"], src["residual"])):
        row = []
        for c, (a, b, bits) in enumerate(zip(x, update, r)):
            value = _f32(_number(a, "NonFiniteSource") + _number(b, "NonFiniteSource"))
            _require(math.isfinite(value), "NonFiniteSource")
            if _word(value) != bits:
                _number(bits, "NonFiniteSource")
                raise ValueError(f"ResidualMismatch token={t} channel={c}")
            row.append(value)
        result.append(row)
    return result


def _rms(row, gamma):
    squares = 0.0
    for x in row:
        squares = _f32(squares + _f32(x * x))
    _require(math.isfinite(squares), "NonFiniteNormalization")
    mean = _f32(squares / _WIDTH)
    inv = _f32(1 / _f32(math.sqrt(_f32(mean + _EPSILON))))
    result = [_f32(_f32(x * inv) * weight) for x, weight in zip(row, gamma)]
    _require(all(map(math.isfinite, result)), "NonFiniteNormalization")
    return result


# Strict expNeg4 range reduction. Rounding each intermediate, including the
# high and low parts of ln(2), is observable after the W2 requantization.
_LN2_HI, _LN2_LO = _f32(6.9314575195e-1), _f32(1.4286067653e-6)
_HALF_LN2, _THREE_HALVES_LN2 = _f32(0.5 * math.log(2)), _f32(1.5 * math.log(2))
_LOG2_E = _f32(math.log2(math.e))
_P1, _P2 = _f32(1.6666625440e-1), _f32(2.7667332906e-3)


@lru_cache(maxsize=256)
def _silu(x):
    a = min(abs(x), 104.0)
    k = int(_f32(_f32(a * _LOG2_E) + 0.5)) if a > _THREE_HALVES_LN2 else int(a > _HALF_LN2)
    hi, lo = _f32(a - _f32(k * _LN2_HI)), _f32(k * _LN2_LO)
    r = _f32(hi - lo)
    r2 = _f32(r * r)
    c = _f32(r + _f32(r2 * _f32(_P1 - _f32(r2 * _P2))))
    correction = _f32(_f32(_f32(_f32(r * c) / _f32(2 + c)) + lo) - hi) if a > 2 ** -13 else -a
    tail = _f32(math.ldexp(_f32(1 + correction), -k))
    return _f32(x * _f32((tail if x < 0 else 1.0) / _f32(1 + tail)))


def _compare(observed, row, t, mismatch, nonfinite=None):
    # The expected row is already finite. Decode only a mismatching word to
    # distinguish a nonfinite observation from a bit error (including -0).
    for c, (bits, expected) in enumerate(zip(observed, row)):
        if bits != _word(expected):
            where = f" token={t} channel={c}"
            if nonfinite is not None:
                _number(bits, nonfinite + where)
            raise ValueError(mismatch + where)


def _tap(candidate, key, rows):
    for t, row in enumerate(rows):
        _compare(candidate["tap"][key][t], row, t, _TAPS[key], f"NonFiniteIntermediate {key}")


def _activations(rows, packs, refs, ops):
    digest = hashlib.sha256()
    for row in rows:
        digest.update(struct.pack(f"<{len(row)}f", *row))
    for op in ops:
        _expect(refs[op], {"input_sha256": digest.hexdigest()}, "ReferenceBinding")
    op = ops[0]
    width = _SHAPES[op][1]
    _rows(packs, len(rows), (width + _GROUP - 1) // _GROUP, "GroupCoverage")
    validated = []
    for t, (row, groups) in enumerate(zip(rows, packs)):
        packed = []
        for g, group in enumerate(groups):
            start = g * _GROUP
            end = min(start + _GROUP, width)
            _record(group, "GroupCoverage", {"k0", "width", "dx", "codes"})
            _expect(group, {"k0": start, "width": end - start}, "GroupCoverage")
            codes = _array(group["codes"], "GroupCoverage")
            _require(len(codes) == end - start, "GroupCoverage")
            # Finish the entire live reduction, including a partial last group,
            # before committing the first code. Zero groups have unsigned 128.
            peak = max(abs(row[i]) for i in range(start, end))
            dx = _f32(peak / 127)
            inv = _f32(1 / dx) if dx else 0.0
            _require(math.isfinite(inv) and (dx or not peak), "InvalidScale")
            if group["dx"] != _word(dx):
                raise ValueError(f"ActivationScaleMismatch {op} token={t} group={g}")
            for i, code in enumerate(codes, start):
                expected = 128 + round(_f32(row[i] * inv)) if row[i] else 128
                if type(code) is not int or code != expected:
                    raise ValueError(f"ActivationCodeMismatch {op} token={t} channel={i}")
            packed.append((codes, dx))
        validated.append(packed)
    return validated


def _project(op, key, groups, matrices, refs, candidate):
    partials = candidate["projections"][op]["partials"]
    result = []
    for t, packed in enumerate(groups):
        acc = [0.0] * _SHAPES[op][0]
        for (c, g, dw, weights, total), tap in zip(matrices[op], partials[t]):
            _record(tap, "ProjectionCoverage", {"raw", "corrected", "scale", "term", "acc"})
            codes, dx = packed[g]
            raw = sum(codes[i] * w for i, w in weights)
            dot = raw - 128 * total
            _expect(tap, {"raw": raw, "corrected": dot}, "IntegerPartialMismatch")
            scale = _f32(dx * dw)
            term = _f32(_f32(dot) * scale)
            acc[c] = _f32(acc[c] + term)
            for name, value in (("scale", scale), ("term", term), ("acc", acc[c])):
                _require(math.isfinite(value), "NonFinitePartial")
                if tap[name] != _word(value):
                    _number(tap[name], "NonFinitePartial")
                    raise ValueError("GroupPartialMismatch")
        result.append(acc)
    # A method-6 and candidate pair that agree with each other is insufficient.
    for t, row in enumerate(result):
        _compare(refs[op]["output"][t], row, t, f"ReferenceMismatch {op}")
    _tap(candidate, key, result)
    return result


def _hidden(residual, gamma, matrices, refs, candidate):
    u = [_rms(row, gamma) for row in residual]
    _tap(candidate, "u", u)
    shared = _activations(u, candidate["packs"]["shared"], refs, ("W1", "W3"))
    gates = _project("W1", "g", shared, matrices, refs, candidate)
    ups = _project("W3", "v", shared, matrices, refs, candidate)
    # The gate buffer is dead after its tap. Preserve signed zero even when
    # skipping the polynomial on the many implicit zero channels.
    for gate, up in zip(gates, ups):
        for c, (x, y) in enumerate(zip(gate, up)):
            gate[c] = _f32(_silu(x) * y) if x else x * y
        _require(all(map(math.isfinite, gate)), "NonFiniteSwiGLU")
    _tap(candidate, "z", gates)
    return gates


def validate_case(record):
    """Replay the dense FFN boundary and check untimed taps and plain method-6 controls."""
    _envelope(record, "h5.2f.case.v1")
    _record(record, "MissingCapture", _COMMON | {"packing", "comparison", "layer", "tokens", "source", "views",
                                                "method6", "candidate"})
    _expect(record, {"comparison": "fp32-bitwise"}, "RouteMismatch")
    _require(_identical(record["packing"], _PACKING), "PackingMismatch")
    layer = _uint(record["layer"], reason="WeightBinding")
    _require(layer < 24, "WeightBinding")
    n = _uint(record["tokens"], 32, positive=True, reason="InvalidTokenCount")
    _views(record["views"], n)
    src = _record(record["source"], "MissingCapture", {*_INPUTS, "norms", "weights"})
    for key in _INPUTS:
        _rows(src[key], n, _WIDTH, "MissingCapture")
    candidate, refs = record["candidate"], record["method6"]
    _capture(candidate, n)
    tensors = _tensors(layer)
    norms = _norms(src["norms"], tensors)
    matrices = _projection_bindings(refs, candidate["projections"], src["weights"], tensors, n)
    _record(candidate["packs"], "IncompatibleInputQuantization", {"shared", "down"})
    residual = _residual(src)
    z = _hidden(residual, norms["ffn_norm"], matrices, refs, candidate)
    packed = _activations(z, candidate["packs"]["down"], refs, ("W2",))
    down = _project("W2", "d", packed, matrices, refs, candidate)
    post = [_rms(row, norms["post_ffn_norm"]) for row in down]
    _tap(candidate, "post", post)
    digest = hashlib.sha256()
    for t, (r, branch) in enumerate(zip(residual, post)):
        after = candidate["residual_after"][t]
        if after != src["residual"][t]:
            _compare(after, r, t, "ResidualMutation")
        out = [_f32(a + b) for a, b in zip(r, branch)]
        _require(all(map(math.isfinite, out)), "NonFiniteOutput")
        _compare(candidate["output"][t], out, t, "OutputMismatch", "NonFiniteOutput")
        digest.update(struct.pack(f"<{_WIDTH}f", *out))
    return dict(kind="synthetic", promoted=False, status="ok", layer=layer, shared_input=True,
                group_widths=[min(_GROUP, _HIDDEN - i) for i in range(0, _HIDDEN, _GROUP)],
                projection_words=sum(p["checked"] for p in candidate["projections"].values()),
                compared_words=candidate["checked"], published_bytes=candidate["published_bytes"],
                output_sha256=digest.hexdigest(), first_divergence=None, max_abs_error=0)


_DISPATCHES = {"per_projection": [["W1"], ["W3"], ["W2"]], "batched": [["W1", "W3"], ["W2"]], "fused": [_ORDER]}
_TRANSFERS = {
    "per_projection": (("publish", "u"), ("acquire", "g"), ("publish", "u"), ("acquire", "v"),
                       ("publish", "z"), ("acquire", "d")),
    "batched": (("publish", "u"), ("acquire", "g"), ("acquire", "v"), ("publish", "z"), ("acquire", "d")),
    "fused": (("publish", "r"), ("acquire", "out")),
}
_FORCED = {"requested", "selected", "reported", "fallback"}
_RUN = _FORCED | _PUBLICATION.keys() | {"timed", "debug_taps", "window_ns", "calls", "operations", "transfers",
                                        "host_views", "binding", "matched_slabs", "checked", "residual_after",
                                        "output_sha256"}


def _forced(record, name):
    _expect(record, {"requested": name, "selected": name, "reported": name, "fallback": None}, "ForcedFallback")


def _dispatches(run, name, tensors):
    expected = _DISPATCHES[name]
    calls = _array(run["calls"], "SubmissionMismatch")
    _require(len(calls) == len(expected) + 2, "SubmissionMismatch")
    dispatch = {}
    count = 0
    for i, call in enumerate(calls):
        _record(call, "SubmissionMismatch", {"id", "kind", "ops", "packed_w_copy_bytes", "tensor_arg_bytes", "rc"})
        kind = "setup" if i == 0 else "ack" if i == len(calls) - 1 else "data"
        _expect(call, {"id": i, "kind": kind}, "SubmissionMismatch")
        _require(call["ops"] == (expected[i - 1] if kind == "data" else []), "SubmissionMismatch")
        _expect(call, {"packed_w_copy_bytes": 0}, "WarmWeightCopy")
        _expect(call, {"tensor_arg_bytes": 0}, "TensorResubmission")
        _expect(call, {"rc": 0}, "DispatchFailed")
        if kind == "data":
            count += 1
            for op in call["ops"]:
                dispatch[op] = i
    operations = _array(run["operations"], "DispatchBinding")
    _require(len(operations) == len(_ORDER), "DispatchBinding")
    for op, entry in zip(_ORDER, operations):
        _record(entry, "DispatchBinding", {"op", "dispatch", "device", "tensor"})
        _expect(entry, {"op": op, "dispatch": dispatch.get(op)}, "DispatchBinding")
        _expect(entry, {"device": "cdsp" if op in dispatch else "cpu"}, "RouteMismatch")
        _expect(entry, {"tensor": tensors.get(op)}, "WeightBinding")
    slabs = _array(run["matched_slabs"], "SlabCoverage")
    _require(len(slabs) == (_HIDDEN // 32 if name == "fused" else 0), "SlabCoverage")
    for index, triple in enumerate(slabs):
        _require(_same(triple, [32 * index] * 3), "SlabBinding")
    return count


def _traffic(run, name):
    views = ["r", "out"] if name == "fused" else ["r", "u", "g", "v", "z", "d", "post", "out"]
    _require(run["host_views"] == views, "HostIntermediate")
    transfers = _array(run["transfers"], "OutputCoverage")
    if name == "fused":
        for entry in transfers:
            _require(_record(entry, "OutputCoverage").get("tensor") in views, "HostIntermediate")
    _require(len(transfers) == len(_TRANSFERS[name]), "OutputCoverage")
    for transfer, (direction, key) in zip(transfers, _TRANSFERS[name]):
        _record(transfer, "OutputCoverage", {"direction", "tensor", "bytes"})
        _expect(transfer, {"direction": direction, "tensor": key, "bytes": 4 * _TOKENS * _width(key)}, "OutputCoverage")


def _control(run, name, ref):
    _record(run, "ControlCoverage", _RUN)
    _forced(run, name)
    _expect(run, {"timed": True, "debug_taps": False}, "TimedCapture")
    _require(_identical(run["binding"], ref["binding"]), "ControlBinding")
    count = _dispatches(run, name, ref["tensors"])
    _traffic(run, name)
    _expect(run, _PUBLICATION, "InvalidPublication")
    _expect(run, {"checked": _TOKENS * _WIDTH}, "OutputCoverage")
    _expect(run, {"residual_after": ref["binding"]["input_sha256"]}, "ResidualMutation")
    _expect(run, {"output_sha256": ref["output_sha256"]}, "OutputMismatch")
    return count


def _stage(stage, previous_end):
    _record(stage, "MissingCapture", {"layer", "reference", "debug", "runs"})
    ref = _record(stage["reference"], "MissingCapture", {"binding", "tensors", "output_sha256", "taps"})
    binding = _record(ref["binding"], "ControlBinding", {"layer", "tokens", "parameters_sha256", "input_sha256"})
    _expect(binding, {"layer": stage["layer"], "tokens": _TOKENS}, "ControlBinding")
    _digest(binding["parameters_sha256"], "ControlBinding")
    _digest(binding["input_sha256"], "ControlBinding")
    _digest(ref["output_sha256"], "OutputMismatch")
    _require(_identical(ref["tensors"], _tensors(stage["layer"])), "WeightBinding")
    for value in _record(ref["taps"], "MissingCapture", _TAPS.keys()).values():
        _digest(value, "TapMismatch")
    debug = _record(stage["debug"], "MissingCapture", {"timed", "window_ns", "binding", "taps"})
    _expect(debug, {"timed": False}, "TimedCapture")
    _require(_identical(debug["binding"], binding), "ControlBinding")
    _record(debug["taps"], "MissingCapture", _TAPS.keys())
    _require(_identical(debug["taps"], ref["taps"]), "TapMismatch")
    start, end = _span(debug["window_ns"], 64, "TimedCapture")
    _require(start >= previous_end, "StageOrder")
    runs = _record(stage["runs"], "ControlCoverage", _DISPATCHES.keys())
    counts = {name: _control(runs[name], name, ref) for name in _DISPATCHES}
    # Intervals are half-open. The diagnostic may touch, but never occupy,
    # any of the three separately fenced host windows.
    cursor = previous_end
    for a, b in sorted(_span(run["window_ns"], 64, "OverlappingControls") for run in runs.values()):
        _require(a >= previous_end, "StageOrder")
        _require(a >= cursor, "OverlappingControls")
        _require(b <= start or a >= end, "TimedCapture")
        cursor = b
    return max(cursor, end), counts


def validate_executor_evidence(record):
    """Reconcile synthetic control ledgers with their immutable per-layer references."""
    _envelope(record, "h5.2f.executor.v1")
    _expect(record, {"source": "offline_fixture", "board_traffic": None, "disposition": "BLOCKED"},
            "SyntheticBoardClaim")
    _expect(record, {"measured_speedup": None}, "PerformanceClaim")
    _expect(record, {"model_sha256": _MODEL["model_sha256"]}, "ControlBinding")
    _require(_identical(record.get("host_clock"), {"source": "CLOCK_MONOTONIC", "unit": "ns"}), "ClockSource")
    variant = _record(record.get("variant"), "RouteMismatch", _FORCED | _PRECISION.keys() | {"transport"})
    _forced(variant, _ROUTE)
    _expect(variant, dict(_PRECISION, transport="bounded_rpc"), "RouteMismatch")
    pilot = _record(record.get("captured"), "MissingCapturedFFN")
    _expect(pilot, {"layer": 8}, "MissingCapturedFFN")
    sweep = _array(record.get("sweep"), "WeightCoverage")
    _require(len(sweep) == 24, "WeightCoverage")
    for layer, stage in enumerate(sweep):
        _expect(_record(stage, "WeightCoverage"), {"layer": layer}, "WeightCoverage")
    _record(record, "EvidenceMismatch", _COMMON | {"source", "board_traffic", "disposition", "measured_speedup",
                                                   "model_sha256", "host_clock", "variant", "captured", "sweep"})
    end, captured = _stage(pilot, 0)
    reference = pilot["reference"]
    words = pilot["runs"]["fused"]["checked"]
    totals = dict.fromkeys(_DISPATCHES, 0)
    parameters = set()
    for stage in sweep:
        end, counts = _stage(stage, end)
        ref = stage["reference"]
        binding = ref["binding"]
        _require(binding["input_sha256"] == reference["binding"]["input_sha256"], "ControlBinding")
        if stage["layer"] == pilot["layer"]:
            _require(_identical(ref, reference), "ControlBinding")
        _require(binding["parameters_sha256"] not in parameters, "WeightCoverage")
        parameters.add(binding["parameters_sha256"])
        for name, count in counts.items():
            totals[name] += count
        words += stage["runs"]["fused"]["checked"]
    return dict(kind="synthetic", promoted=False, board_traffic=None, disposition="BLOCKED", measured_speedup=None,
                captured_layer=pilot["layer"], weight_sets=len(parameters), captured_submissions=captured,
                sweep_submissions=totals, fused_compared_words=words, fused_host_intermediate_bytes=0,
                warm_packed_w_copy_bytes=0)

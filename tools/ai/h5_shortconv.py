"""Offline H5.2H ShortConv replay. Synthetic records cannot establish device execution."""

import hashlib
import math
import struct
from collections import Counter

if __package__:
    from .h5_mapping import (_BODY, _MODEL, _TOKENS, _array, _expect, _identical, _record,
                             _require, _same, _text, _uint)
    from .h5_session import _M6, _digest
else:
    from h5_mapping import (_BODY, _MODEL, _TOKENS, _array, _expect, _identical, _record,
                            _require, _same, _text, _uint)
    from h5_session import _M6, _digest


__all__ = ["validate_case", "validate_executor_evidence"]

# Pinned Text geometry in lfm3_omni_config.zig. The kernel includes the current sample.
_WIDTH, _TAPS, _EPS = 2048, 7, 1e-5
_PAST = _TAPS - 1
_PLAN = ["conv", "conv"] + ["full", "conv", "sliding", "conv"] * 5 + ["full", "conv"]
_FLOAT = struct.Struct("<f")
_ROW = struct.Struct(f"<{_WIDTH}f")
_BCX = struct.Struct(f"<{3 * _WIDTH}f")
_EMPTY = [bytes(_ROW.size)] * _PAST
_GUARD = bytes.fromhex("a55aa55a") * _WIDTH
_HISTORY = dict(rows=_PAST, shape=[_PAST, _WIDTH], strides=[_ROW.size, 4], bytes=_PAST * _ROW.size,
                dtype="fp32", order="oldest_first", source="bx")
_RMS, _ADD = "rms.strict.f32.v1", "add.strict.f32.v1"
_VARIANT = "shortconv-sync-fp32"
_ROUTE = dict(epilogue="fp32", intermediate="fp32", accumulation="fp32", explicit_dma=False, debug_timed=False)
_PACKING = dict(dtype="Q8_0", revision=1, scale_group=_WIDTH, zero_point=128, transform=0,
                scaling="absmax/127", rounding="nearest_even")
_SYNTHETIC = dict(kind="synthetic", decision="BLOCKED", promoted=False)
_PROJECTIONS = {"in_proj": (3 * _WIDTH, "normalized", "bcx"), "out_proj": (_WIDTH, "gated", "projected")}
_OPS = (
    ("operator_rms", ["hidden"], "normalized"),
    ("in_proj", ["normalized"], "bcx"),
    ("multiply", ["bcx.B", "bcx.x"], "bx"),
    ("depthwise", ["before", "bx", "filter"], "convolution"),
    ("gate", ["convolution", "bcx.C"], "gated"),
    ("out_proj", ["gated"], "projected"),
    ("post_rms", ["projected"], "post"),
    ("add", ["hidden", "post"], "output"),
)


def _envelope(record, schema, fields):
    _record(record, "SyntheticEvidence")
    _require(record.get("promoted") is False, "PromotionForbidden")
    _require(record.get("measured_speedup") is None, "PerformanceClaim")
    _expect(record, dict(_SYNTHETIC, schema=f"h5.2h.{schema}.v1"), "SyntheticEvidence")
    _record(record, "SyntheticEvidence", fields | _SYNTHETIC.keys() | {"schema", "route"})


def _tensor(layer, name):
    return f"blk.{layer}.{name}.weight"


def _operations(ops, layer, route=None):
    """The replay and both timed routes must have the same residual boundary."""
    _require(len(_array(ops, "BoundaryOrder")) == len(_OPS), "BoundaryOrder")
    for op, (name, inputs, output) in zip(ops, _OPS):
        _record(op, "BoundaryOrder")
        _require(op.get("op") == name and op.get("inputs") == inputs and op.get("output") == output,
                 "BoundaryOrder")
        keys = {"op", "inputs", "output"}
        if name in ("operator_rms", "post_rms", "add"):
            _expect(op, {"primitive": _ADD if name == "add" else _RMS}, "SharedPrimitiveMismatch")
            keys.add("primitive")
            if name != "add":
                _expect(op, {"width": _WIDTH}, "NormContract")
                keys.add("width")
        elif name == "in_proj":
            _expect(op, dict(offsets_words=[0, _WIDTH, 2 * _WIDTH], row_stride_bytes=_BCX.size), "BranchLayout")
            keys.update(("offsets_words", "row_stride_bytes"))
        elif name == "depthwise":
            _expect(op, {"causal": True}, "BoundaryOrder")
            _expect(op, {"taps": _TAPS}, "FilterContract")
            keys.update(("causal", "taps"))
        if route is not None:
            control = route == "method6"
            device = "cpu" if control and name not in _PROJECTIONS else "cdsp"
            _expect(op, {"device": device}, "RouteMismatch")
            keys.add("device")
            if name in _PROJECTIONS:
                _expect(op, {"tensor": _tensor(layer, "shortconv." + name)}, "ControlBinding")
                _expect(op, {"kernel": _M6["tag"]}, "ReferenceRoute" if control else "RouteMismatch")
                keys.update(("tensor", "kernel"))
                if control:
                    _expect(op, {"method": _M6["method"]}, "ReferenceRoute")
                    keys.add("method")
        _record(op, "BoundaryOrder", keys)


def _sha256(rows):
    digest = hashlib.sha256()
    for row in rows:
        digest.update(row)
    return digest.hexdigest()


def _f32(value):
    try:
        return _FLOAT.unpack(_FLOAT.pack(value))[0]
    except OverflowError:
        raise ValueError("NonFiniteIntermediate") from None


def _weight(value, reason):
    _require(type(value) in (float, int) and -3.4028234663852886e38 <= value <= 3.4028234663852886e38, reason)
    return _f32(value)


def _entries(rows, width, size, reason):
    seen = set()
    for row in _array(rows, reason):
        _require(len(_array(row, reason)) == size, reason)
        index = row[0]
        _require(type(index) is int and 0 <= index < width and index not in seen, reason)
        seen.add(index)
        yield row


def _parameters(params, layer):
    _record(params, "TensorMismatch", {"operator_rms", "post_rms", "filter", *_PROJECTIONS})
    result = {}
    for name, tensor in (("operator_rms", "attn_norm"), ("post_rms", "post_attention_norm")):
        norm = _record(params[name], "NormContract", {"name", "epsilon", "weight"})
        _expect(norm, {"name": _tensor(layer, tensor)}, "NormBinding")
        _expect(norm, {"epsilon": _EPS}, "NormContract")
        spec = _array(norm["weight"], "NormContract")
        _require(len(spec) == 2, "NormContract")
        gamma = [_weight(spec[0], "NormContract")] * _WIDTH
        for k, value in _entries(spec[1], _WIDTH, 2, "NormContract"):
            gamma[k] = _weight(value, "NormContract")
        result[name] = gamma

    kernel = _record(params["filter"], "FilterContract")
    _expect(kernel, {"name": _tensor(layer, "shortconv.conv")}, "FilterBinding")
    layout = dict(shape=[_WIDTH, _TAPS], strides=[4 * _TAPS, 4], dtype="fp32",
                  order="oldest_to_current", bytes=_TAPS * _ROW.size)
    _expect(kernel, layout, "FilterContract")
    _record(kernel, "FilterContract", layout.keys() | {"name", "rows"})
    filters = []
    for channel, taps in _entries(kernel["rows"], _WIDTH, 2, "FilterContract"):
        _require(len(_array(taps, "FilterContract")) == _TAPS, "FilterContract")
        filters.append((channel, [_weight(w, "FilterContract") for w in taps]))
    result["filter"] = filters

    for name, (m, _, _) in _PROJECTIONS.items():
        matrix = _record(params[name], "TensorMismatch", {"name", "shape", "rows"})
        _expect(matrix, dict(name=_tensor(layer, "shortconv." + name), shape=[m, _WIDTH]), "TensorMismatch")
        rows = []
        for channel, scale, codes in _entries(matrix["rows"], m, 3, "TensorMismatch"):
            scale = _weight(scale, "InvalidWeightScale")
            _require(scale >= 0, "InvalidWeightScale")
            total = 0
            for _, code in _entries(codes, _WIDTH, 2, "InvalidWeightCode"):
                _require(type(code) is int and -128 <= code <= 127, "InvalidWeightCode")
                _require(scale or not code, "InvalidWeightScale")
                total += code
            rows.append((channel, scale, codes, 128 * total))
        result[name] = rows
    return result


def _rms(values, gamma):
    # ops.zig reduces consecutive lanes serially. Round each product and add,
    # including each of the two multiplies on the way out of the norm.
    squares = 0.0
    for x in values:
        squares = _f32(squares + _f32(x * x))
    denominator = _f32(_f32(squares / _WIDTH) + _f32(_EPS))
    scale = _f32(1.0 / _f32(math.sqrt(denominator)))
    return [_f32(_f32(x * scale) * w) for x, w in zip(values, gamma)]


def _project(values, rows, width, dots):
    # Reconstruct the biased HMI1 dot over the nonzero W8 support. All lanes
    # participate in the single activation scale, even those not in the dot.
    dx = _f32(max(map(abs, values)) / 127)
    inv = _f32(1.0 / dx) if dx else 0.0
    out = [0.0] * width
    _require(len(_array(dots, "IntegerPartialMismatch")) == len(rows), "IntegerPartialMismatch")
    for (channel, dw, codes, bias), observed in zip(rows, dots):
        raw = sum((128 + round(_f32(values[k] * inv))) * w for k, w in codes)
        dot = raw - bias
        _require(_same(observed, dot), "IntegerPartialMismatch")
        out[channel] = _f32(0.0 + _f32(_f32(dot) * _f32(dx * dw)))
    return out


_MISMATCH = {"normalized": "NormalizedMismatch", "bcx": "InputProjectionMismatch", "bx": "BxMismatch",
             "convolution": "ConvolutionMismatch", "gated": "GateMismatch", "projected": "OutputProjectionMismatch",
             "post": "PostNormMismatch", "output": "OutputMismatch"}


def _rows(turn, name, count, reason, live=None):
    """Check extent and finiteness before comparing any captured words."""
    rows = _array(turn.get(name), reason)
    _require(len(rows) == count, reason)
    layout = _BCX if name == "bcx" else _ROW
    result = []
    for token, row in enumerate(rows):
        _require(type(row) is str and len(row) == 2 * layout.size, reason)
        try:
            raw = bytes.fromhex(row)
        except ValueError:
            raise ValueError(reason) from None
        _require(len(raw) == layout.size, reason)
        if live is None or token < live:
            values = layout.unpack(raw)
            if not all(map(math.isfinite, values)):
                if name == "hidden":
                    raise ValueError("NonFiniteInput")
                if name in ("before", "after", "staged"):
                    raise ValueError("NonFiniteHistory")
                channel = next(i for i, x in enumerate(values) if not math.isfinite(x))
                error = "NonFiniteOutput" if name == "output" else f"NonFiniteIntermediate {name}"
                raise ValueError(f"{error} token={token} channel={channel}")
        result.append(raw)
    return result


def _compare(capture, name, token, expected):
    observed = capture[name][token]
    if expected != observed:
        # Comparing bytes, not Python floats, distinguishes the two zeros.
        first = next(i for i, (a, b) in enumerate(zip(expected, observed)) if a != b)
        raise ValueError(f"{_MISMATCH[name]} token={token} channel={first // 4}")


def _reference(method6, capture, layer, count):
    _record(method6, "ReferenceCoverage", _PROJECTIONS.keys())
    for name, (m, source, target) in _PROJECTIONS.items():
        ref = _record(method6[name], "ReferenceCoverage")
        _expect(ref, _M6, "ReferenceRoute")
        _expect(ref, dict(m=m, k=_WIDTH, n=count, checked=count * m), "ReferenceCoverage")
        _expect(ref, dict(tensor=_tensor(layer, "shortconv." + name), input_sha256=_sha256(capture[source]),
                          output_sha256=_sha256(capture[target])), "ReferenceBinding")
        _record(ref, "ReferenceRoute", _M6.keys() | {"m", "k", "n", "checked", "tensor", "input_sha256", "output_sha256"})


def _replay(turn, layer, params, hidden, output, history, done, publish):
    if not done:
        return history
    capture = {name: _rows(turn, name, done, "BoundaryOrder") for _, _, name in _OPS[:-1]}
    capture["output"] = output
    for key in ("in_dots", "out_dots"):
        _require(len(_array(turn.get(key), "IntegerPartialMismatch")) == done, "IntegerPartialMismatch")

    # Only independently reconstructed Bx enters the private suffix. Neither
    # the observed history nor a diagnostic tap seeds the next computation.
    staged = history.copy()
    for t in range(done):
        x = _ROW.unpack(hidden[t])
        normalized = _rms(x, params["operator_rms"])
        _compare(capture, "normalized", t, _ROW.pack(*normalized))
        bcx = _project(normalized, params["in_proj"], 3 * _WIDTH, turn["in_dots"][t])
        _compare(capture, "bcx", t, _BCX.pack(*bcx))
        bx = _ROW.pack(*(bcx[c] * bcx[2 * _WIDTH + c] for c in range(_WIDTH)))
        _compare(capture, "bx", t, bx)
        staged.append(bx)
        convolution = [0.0] * _WIDTH
        for channel, weights in params["filter"]:
            acc = 0.0
            for row, w in zip(staged, weights):
                sample = _FLOAT.unpack_from(row, 4 * channel)[0]
                acc = _f32(acc + _f32(w * sample))
            convolution[channel] = acc
        del staged[0]
        _compare(capture, "convolution", t, _ROW.pack(*convolution))
        gated = [_f32(v * bcx[_WIDTH + c]) for c, v in enumerate(convolution)]
        _compare(capture, "gated", t, _ROW.pack(*gated))
        projected = _project(gated, params["out_proj"], _WIDTH, turn["out_dots"][t])
        _compare(capture, "projected", t, _ROW.pack(*projected))
        post = _rms(projected, params["post_rms"])
        _compare(capture, "post", t, _ROW.pack(*post))
        if publish:
            _compare(capture, "output", t, _ROW.pack(*(a + b for a, b in zip(x, post))))
    _reference(turn.get("method6"), capture, layer, done)
    return staged


_STEPS = {"run": ["stage", "drain", "commit"], "cancel": ["stage", "cancel", "drain", "discard"],
          "abort": ["stage", "cancel", "drain", "discard", "reset"], "reset": ["drain", "reset"]}
_TICKET = {"epoch", "seq", "generation", "id"}
_REQUEST = _TICKET | {"op", "start", "valid", "mask", "interrupt_after"}
_COMPLETION = _TICKET | {"status", "next_generation", "end", "finite", "fenced", "published_bytes"}
_TURN = {"request", "completion", "steps", "hidden", "hidden_after", "read_rows", "before", "staged", "after",
         "output", "repeat_output_sha256", "repeat_history_sha256"}
_DIAGNOSTICS = {"method6", "in_dots", "out_dots", *[name for _, _, name in _OPS[:-1]]}


def _transaction(turn, request, position, generation):
    op = request["op"]
    _require(_text(op) and op in _STEPS, "BoundaryOrder")
    _expect(request, {"generation": generation}, "StaleGeneration")
    _expect(request, {"start": position}, "PositionConflict")
    n = _uint(request["valid"], reason="InvalidMask")
    mask = _array(request["mask"], "InvalidMask")
    _require(n <= len(mask) and (n == 0) == (op == "reset") and
             all(bit is (i < n) for i, bit in enumerate(mask)), "InvalidMask")
    interrupted = op in ("cancel", "abort")
    if interrupted:
        done = _uint(request["interrupt_after"], reason="UndrainedCancellation")
        _require(done <= n, "UndrainedCancellation")
    else:
        _require(request["interrupt_after"] is None, "InvalidPublication")
        done = n
    _require(_same(turn.get("read_rows"), list(range(done))), "PaddingRead")
    steps = _array(turn.get("steps"), "BoundaryOrder")
    _require(steps.count("commit") <= 1, "DuplicateCommit")
    _require(steps == _STEPS[op], "UndrainedCancellation" if interrupted else "InvalidPublication")
    completion = _record(turn.get("completion"), "InvalidPublication", _COMPLETION)
    _expect(completion, {key: request[key] for key in _TICKET}, "StaleCompletion")
    _expect(completion, dict(finite=True, fenced=True, status="cancelled" if interrupted else "ok"),
            "InvalidPublication")
    _expect(completion, {"published_bytes": n * _ROW.size if op == "run" else 0},
            "CancelledPublication" if interrupted else "InvalidPublication")
    end = position + n if op == "run" else position if op == "cancel" else 0
    next_generation = generation + int(op != "run")
    _expect(completion, {"end": end}, "PositionConflict")
    _expect(completion, {"next_generation": next_generation}, "StaleGeneration")
    return done, end, next_generation


def validate_case(record):
    """Replay exact synthetic FP32 words, including private and published state."""
    _envelope(record, "case", {"comparison", "packing", "history", "ops", "layer", "parameters", "turns"})
    _expect(record, {"comparison": "fp32-bitwise"}, "RouteMismatch")
    _require(_identical(record["route"], dict(_ROUTE, device="cdsp", variant=_VARIANT)), "RouteMismatch")
    _require(_identical(record["packing"], _PACKING), "RouteMismatch")
    _require(_identical(record["history"], _HISTORY), "HistoryContract")
    layer = _uint(record["layer"], reason="NotShortConvLayer")
    _require(layer < len(_PLAN) and _PLAN[layer] == "conv", "NotShortConvLayer")
    _operations(record["ops"], layer)
    params = _parameters(record["parameters"], layer)
    states = {}
    digest = hashlib.sha256()
    epoch = None
    last_id = commits = cancelled = resets = padded = compared = 0
    _require(_array(record["turns"], "BoundaryOrder"), "BoundaryOrder")
    for turn in record["turns"]:
        _record(turn, "BoundaryOrder")
        request = _record(turn.get("request"), "StaleCompletion", _REQUEST)
        seq = request["seq"]
        _require(_text(seq), "StaleCompletion")
        if epoch is None:
            epoch = _uint(request["epoch"], positive=True, reason="StaleCompletion")
        _expect(request, {"epoch": epoch}, "StaleCompletion")
        _require(_uint(request["id"], reason="StaleCompletion") > last_id, "DuplicateCommit")
        last_id = request["id"]
        pos, generation, history = states.get(seq, (0, 1, _EMPTY))
        done, end, next_generation = _transaction(turn, request, pos, generation)
        op, n, physical = request["op"], request["valid"], len(request["mask"])
        publish = op == "run"
        hidden = _rows(turn, "hidden", physical, "InputMutation", n)
        _require(turn.get("hidden_after") == turn["hidden"], "InputMutation")
        output = _rows(turn, "output", physical, "OutputCoverage", n if publish else 0)
        for i in range(n if publish else 0, physical):
            _require(output[i] == _GUARD, "PaddingWrite" if i >= n else "CancelledPublication")
        before = _rows(turn, "before", _PAST, "HistoryCoverage")
        staged = _rows(turn, "staged", _PAST, "HistoryCoverage")
        after = _rows(turn, "after", _PAST, "HistoryCoverage")
        _require(before == history, "HistoryMismatch")
        private = _replay(turn, layer, params, hidden, output, history, done, publish)
        _require(staged == private, "StagedHistoryMismatch")
        if publish:
            committed = private
            _require(after == committed, "HistoryMismatch")
            commits += 1
            compared += n * _WIDTH
            for i in range(n):
                digest.update(output[i])
        elif op == "cancel":
            committed = history
            _require(after == committed, "CancelledStateMutation")
        else:
            committed = _EMPTY
            _require(after == committed, "ResetStateNotCleared")
            resets += 1
        cancelled += int(op in ("cancel", "abort"))
        padded += physical - n
        _expect(turn, {"repeat_output_sha256": _sha256(output)}, "NondeterministicOutput")
        _expect(turn, {"repeat_history_sha256": _sha256(committed)}, "NondeterministicHistory")
        _record(turn, "BoundaryOrder", _TURN | _DIAGNOSTICS if done else _TURN)
        states[seq] = (end, next_generation, committed)

    return dict(_SYNTHETIC, layer=layer, commits=commits, cancelled=cancelled, resets=resets, padded_rows=padded,
                positions={seq: state[0] for seq, state in states.items()}, compared_words=compared,
                history_rows=_PAST, history_bytes=_HISTORY["bytes"], output_sha256=digest.hexdigest(),
                history_sha256={seq: _sha256(state[2]) for seq, state in states.items()},
                first_divergence=None, max_abs_error=0)


# GGUF dimensions are contiguous-first, unlike the [M,K] projections in the trace.
_CONFIG = dict(sha256="17e3792551ef56b37e85bbd1e6e968f70dc5b4b14c96f1339d0be85e0ba46875",
               num_hidden_layers=len(_PLAN), hidden_size=_WIDTH, num_key_value_heads=4, conv_L_cache=_TAPS,
               norm_eps=_EPS, use_sandwich_norm=True,
               layer_types=[kind if kind == "conv" else kind + "_attention" for kind in _PLAN])
_CONV = (("shortconv.in_proj", [_WIDTH, 3 * _WIDTH], "Q8_0"), ("shortconv.conv", [_TAPS, _WIDTH], "F32"),
         ("shortconv.out_proj", [_WIDTH, _WIDTH], "Q8_0"))
_ATTN = (("attn_q", [_WIDTH, _WIDTH], "Q8_0"), ("attn_k", [_WIDTH, 512], "Q8_0"),
         ("attn_v", [_WIDTH, 512], "Q8_0"), ("attn_gate", [_WIDTH, 16], "Q8_0"),
         ("attn_output", [_WIDTH, _WIDTH], "Q8_0"))
_NORMS = (("attn_norm", [_WIDTH], "F32"), ("post_attention_norm", [_WIDTH], "F32"))
_FFN = ((7680, _WIDTH), (7680, _WIDTH), (_WIDTH, 7680))


def _inventory(inventory):
    _record(inventory, "HistoricalInventory", {"gguf", "config", "plan", "trace", "historical"})
    gguf = _record(inventory["gguf"], "ModelMismatch", {"sha256", "general", "lfm3", "blocks"})
    _expect(gguf, {"sha256": _MODEL["model_sha256"]}, "ModelMismatch")
    _require(_identical(gguf["general"], dict(architecture="lfm3", file_type=7, quantization_version=2)),
             "ModelMismatch")
    _require(_identical(inventory["config"], _CONFIG), "ConfigMismatch")
    text = _record(gguf["lfm3"], "ModelMismatch", {"block_count", "embedding_length", "shortconv", "attention"})
    _expect(text, dict(block_count=len(_PLAN), embedding_length=_WIDTH), "ModelMismatch")
    _require(_identical(text["shortconv"], {"l_cache": _TAPS}), "FilterContract")
    attention = _record(text["attention"], "LayerPattern", {"layer_norm_rms_epsilon", "sliding_window",
                                                            "head_count_kv", "sliding_window_pattern"})
    _expect(attention, dict(layer_norm_rms_epsilon=_EPS, sliding_window=256), "LayerPattern")
    heads = _array(attention["head_count_kv"], "LayerPattern")
    sliding = _array(attention["sliding_window_pattern"], "LayerPattern")
    _require(len(heads) == len(sliding) == len(_PLAN), "LayerPattern")
    kinds = []
    for kv, swa in zip(heads, sliding):
        _require(type(kv) is int and kv in (0, _CONFIG["num_key_value_heads"]) and type(swa) is bool
                 and (kv or not swa), "LayerPattern")
        kinds.append("sliding" if swa else "full" if kv else "conv")
    _require(kinds == _PLAN, "LayerPattern")
    _require(inventory["plan"] == kinds, "BranchOrder")
    blocks = _array(gguf["blocks"], "TensorMismatch")
    _require(len(blocks) == len(kinds), "TensorMismatch")
    trace = _record(inventory["trace"], "ProjectionCoverage", {"schema", "source", "events"})
    _expect(trace, dict(schema=1, source="synthetic_shape_replay"), "ProjectionCoverage")
    events = _array(trace["events"], "ProjectionCoverage")
    _require(len(events) == sum(_BODY.values()) + 1, "ProjectionCoverage")
    # Schema 1 cannot tell full from sliding. Match each block's operator
    # projections and FFN in order, not just the global shape histogram.
    counts = Counter()
    layers = {"conv": [], "full": [], "sliding": []}
    index = conv_outputs = 0
    for layer, kind in enumerate(kinds):
        layers[kind].append(layer)
        tensors = (_CONV if kind == "conv" else _ATTN) + _NORMS
        block = _array(blocks[layer], "TensorMismatch")
        _require(len(block) == len(tensors), "TensorMismatch")
        shapes = []
        for entry, (name, dims, dtype) in zip(block, tensors):
            _require(_identical(entry, dict(name=_tensor(layer, name), dims=dims, dtype=dtype)), "TensorMismatch")
            if dtype == "Q8_0":
                k, m = entry["dims"]
                shapes.append((m, k))
        for m, k in (*shapes, *_FFN):
            expected = dict(seq=index, m=m, k=k, n=_TOKENS, path="hmx", dtype="Q8_0")
            _require(_identical(events[index], expected), "ProjectionOrder")
            counts[m, k] += 1
            if kind == "conv" and m == k == _WIDTH:
                conv_outputs += 1
            index += 1
    head = dict(seq=index, m=128000, k=_WIDTH, n=1, path="cpu", dtype="Q8_0")
    _require(_identical(events[index], head), "ProjectionOrder")
    conv_inputs = counts[3 * _WIDTH, _WIDTH]
    squares = counts[_WIDTH, _WIDTH]
    historical = dict(tentative_conv_layers=10, body_projections=index, input_shape_mkn=[3 * _WIDTH, _WIDTH, _TOKENS],
                      input_calls=conv_inputs, square_calls=squares, gate_calls=counts[16, _WIDTH])
    _require(counts == _BODY and _identical(inventory["historical"], historical), "HistoricalInventory")
    return dict(conv_layers=layers["conv"], full_layers=layers["full"], sliding_layers=layers["sliding"],
                tentative_count_matches=len(layers["conv"]) == historical["tentative_conv_layers"],
                body_projections=index, conv_inputs=conv_inputs, conv_outputs=conv_outputs,
                attention_square_projections=squares - conv_outputs, head_count=len(events) - index,
                filter_taps=_TAPS, history_rows=_PAST)


def _shared(shared):
    _record(shared, "MissingSharedPrimitive", {"rms", "add", "F", "G", "H", "approved_digest"})
    _require(shared["approved_digest"] is None, "SyntheticEvidence")
    rms = _record(shared["rms"], "MissingSharedPrimitive")
    _expect(rms, {"id": _RMS}, "SharedPrimitiveMismatch")
    _require(_identical(rms, dict(id=_RMS, epsilon=_EPS, width=_WIDTH, reduction="left_to_right", accumulation="fp32")),
             "NormContract")
    _require(_identical(shared["add"], dict(id=_ADD, width=_WIDTH, accumulation="fp32")), "SharedPrimitiveMismatch")
    for stage in ("F", "G", "H"):
        contract = _record(shared[stage], "MissingSharedPrimitive")
        if stage == "F":
            edge = "input"
            expected = dict(ffn_norm=_RMS, post_ffn_norm=_RMS, residual_add=_ADD)
        else:
            edge = "output"
            expected = dict(operator_rms=_RMS, post_rms=_RMS, add=_ADD)
        _expect(contract, {edge: "operator_residual"}, "ResidualHandoff")
        _expect(contract, expected, "SharedPrimitiveMismatch")
        _record(contract, "SharedPrimitiveMismatch", expected.keys() | {edge})
    return [_RMS, _ADD]


_SETTINGS = dict(cpu="cortex_a78c", threads=4, affinity=[0, 1, 2, 3], placement=False, schedule=[_TOKENS],
                 sequences=1, cached_tokens=0, phase="hidden_to_fenced_residual_and_history")
_BINDING = {"layer", "tokens", "input_sha256", "before_sha256", "output_sha256", "history_sha256"}
_TRIAL = {"requested", "selected", "reported", "fallback", "settings", "binding", "ops", "window_ns",
          "fenced", "status", "finite", "history", "checked_words"}


def _trial(trial, reference, route):
    _record(trial, "ControlCoverage", _TRIAL)
    _expect(trial, dict(requested=route, selected=route, reported=route, fallback=None), "RouteMismatch")
    _expect(trial, dict(fenced=True, finite=True, status=0), "InvalidPublication")
    _expect(trial, {"checked_words": _TOKENS * _WIDTH}, "ControlCoverage")
    settings = _record(trial["settings"], "ScheduleMismatch")
    _expect(settings, {"affinity": _SETTINGS["affinity"]}, "AffinityMismatch")
    _require(_identical(settings, _SETTINGS), "ScheduleMismatch")
    _require(_identical(trial["history"], _HISTORY), "HistoryContract")
    binding = _record(trial["binding"], "ControlBinding", _BINDING)
    _expect(binding, {k: reference[k] for k in ("layer", "tokens", "input_sha256", "before_sha256")}, "ControlBinding")
    _expect(binding, {"output_sha256": reference["output_sha256"]}, "OutputMismatch")
    _expect(binding, {"history_sha256": reference["history_sha256"]}, "HistoryMismatch")
    _operations(trial["ops"], reference["layer"], route)
    window = _array(trial["window_ns"], "InvalidInterval")
    _require(len(window) == 2, "InvalidInterval")
    start, end = (_uint(ns, reason="InvalidInterval") for ns in window)
    _require(start < end, "InvalidInterval")
    return start, end


def validate_executor_evidence(record):
    """Reconcile synthetic metadata and paired observations; never approve a gate."""
    _envelope(record, "executor", {"source", "board_traffic", "measured_speedup", "dropped_events", "clock",
                                   "shared", "inventory", "layers"})
    _expect(record, dict(source="offline_fixture", board_traffic=None), "SyntheticEvidence")
    _expect(record, {"dropped_events": 0}, "DroppedEvents")
    _require(_identical(record["clock"], dict(source="CLOCK_MONOTONIC", unit="ns")), "ClockMismatch")
    _require(_identical(record["route"], dict(_ROUTE, transport="bounded_rpc")), "RouteMismatch")
    report = _inventory(record["inventory"])
    primitives = _shared(record["shared"])
    layers = _array(record["layers"], "LayerCoverage")
    _require(len(layers) == len(report["conv_layers"]), "LayerCoverage")
    durations = {"control": [], "candidate": []}
    state_bytes = {"control": 0, "candidate": 0}
    windows = []
    before = _sha256(_EMPTY)
    for layer, pair in zip(report["conv_layers"], layers):
        _expect(_record(pair, "LayerCoverage"), {"layer": layer}, "LayerCoverage")
        _record(pair, "ControlCoverage", {"layer", "reference", "control", "candidate"})
        reference = _record(pair["reference"], "ControlBinding", _BINDING)
        _expect(reference, dict(layer=layer, tokens=_TOKENS, before_sha256=before), "ControlBinding")
        for key in ("input_sha256", "history_sha256", "output_sha256"):
            _digest(reference[key], "ControlBinding")
        for name, route in (("control", "method6"), ("candidate", _VARIANT)):
            start, end = _trial(pair[name], reference, route)
            windows.append((start, end))
            durations[name].append(end - start)
            state_bytes[name] += pair[name]["history"]["bytes"]
    windows.sort()
    for i in range(1, len(windows)):
        _require(windows[i - 1][1] <= windows[i][0], "OverlappingControls")
    return dict(report, **_SYNTHETIC, board_traffic=None, measured_speedup=None, shared_primitives=primitives,
                history_bytes_per_layer=_HISTORY["bytes"], state_bytes=state_bytes,
                control_ns=durations["control"], candidate_ns=durations["candidate"])

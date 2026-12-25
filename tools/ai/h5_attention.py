"""H5.2G offline attention replay. Synthetic observations cannot establish DSP execution."""

import hashlib
import math
import re
import struct

if __package__:
    from .h5_mapping import _MODEL, _array, _expect, _identical, _record, _require, _same, _uint
else:
    from h5_mapping import _MODEL, _array, _expect, _identical, _record, _require, _same, _uint


__all__ = ["validate_case", "validate_executor_evidence"]

_TILE, _CONTEXT = 32, 32768
_HEADS, _GROUPS, _DIM = 16, 4, 128
_WIDTH, _TOKENS, _WINDOW = _HEADS * _DIM, 256, 256
_EPSILON = 1e-5
_LAYERS = range(2, 24, 2)
_TICKET = {"session_id", "epoch", "plan_id", "sequence_id", "sequence_no", "generation", "request_id"}
_REQUEST = _TICKET | {"start_position", "valid_tokens", "cancel_token", "deadline_ns"}
_COMPLETION = _TICKET | {"status", "end_position", "finite"}
_FLOAT = struct.Struct("<f")
_MAX_FP32 = float.fromhex("0x1.fffffep127")


def _envelope(record, name):
    _record(record, "SyntheticEvidence")
    _expect(record, {"schema": f"h5.2g.{name}.v1", "kind": "synthetic", "promoted": False},
            "SyntheticEvidence")


def _finite(x):
    return type(x) in (float, int) and -_MAX_FP32 <= x <= _MAX_FP32


def _vector(values, width, reason):
    _require(len(_array(values, reason)) == width, reason)
    _require(all(map(_finite, values)), "NonFinite")
    return values


def _close(actual, reference):
    return abs(actual - reference) <= 1e-5 + 1e-4 * abs(reference)


def _unchanged(a, b):
    # Copies and replays must also preserve the sign of a floating-point zero.
    return a == b and (a != 0 or math.copysign(1, a) == math.copysign(1, b))


def _ticket(turn):
    request = _record(turn.get("request"), "PositionConflict", _REQUEST)
    completion = _record(turn.get("completion"), "StaleCompletion", _COMPLETION)
    for key in _TICKET:
        _uint(request[key], positive=True, reason="StaleCompletion")
        _require(_same(completion[key], request[key]), "StaleCompletion")
    _uint(request["cancel_token"], positive=True, reason="CancellationToken")
    _uint(request["deadline_ns"], positive=True, reason="PositionConflict")
    _uint(request["start_position"], reason="PositionConflict")
    _require(_uint(request["valid_tokens"], positive=True, reason="PositionConflict") <= 512, "PositionConflict")
    _expect(completion, {"finite": 1}, "NonFinite")
    return request, completion


def _history(record, window, end):
    capacity = _uint(record.get("capacity"), positive=True, reason="PositionUnavailable")
    prefix = _uint(record.get("prefix"), reason="PositionUnavailable")
    _require(prefix < end <= _CONTEXT and capacity <= _CONTEXT, "PositionUnavailable")
    _require(capacity >= end if window is None else _same(capacity, window), "PositionUnavailable")
    _expect(record, {"first_key": max(0, prefix - capacity)}, "PositionUnavailable")


def _left(position, window):
    return 0 if window is None else max(0, position + 1 - window)


def _allow(keys):
    if keys is not None:
        for key in _array(keys, "RowVisibility"):
            _uint(key, reason="RowVisibility")
        _require(len(keys) == len(set(keys)), "RowVisibility")
    return keys


def _mask(first, stop, position, window, allow):
    start = max(first, _left(position, window))
    stop = min(stop, position + 1)
    if start >= stop:
        return 0
    if allow is None:
        return ((1 << (stop - start)) - 1) << (start - first)
    return sum(1 << (p - first) for p in allow if start <= p < stop)


def _panels(record, end, window, queries):
    """Reconstruct masks before looking at which tiles were actually transferred."""
    tiles = _array(record.get("tiles"), "TileCoverage")
    index = 0
    for first in range(record["first_key"], end, _TILE):
        stop = min(first + _TILE, end)
        masks = [_mask(first, stop, p, window, allow) for p, allow in queries]
        tile = _record(tiles[index], "TileCoverage") if index < len(tiles) else None
        if not any(masks):
            _require(tile is None or tile.get("first") != first, "InvisibleDma")
            continue
        _require(tile is not None and _same(tile.get("first"), first), "TileCoverage")
        _require(_identical(tile.get("masks"), masks), "RowVisibility")
        yield tile, first, stop, masks
        index += 1
    _require(index == len(tiles), "TileCoverage")


# The dense reference works in chronological coordinates, independent of both
# physical slots and the grouping/order used by the online implementation.
def _scores(record, query, q, k, indices):
    dim, keys, scale = record["shape"][2], record["keys"], record["scale"]
    return [scale * math.fsum(query[q + d] * keys[i][k + d] for d in range(dim)) for i in indices]


def _dense(record, row):
    heads, groups, dim = record["shape"]
    first, position, allow = record["first_key"], row["position"], row["allow"]
    start = _left(position, record["window"])
    _require(first <= start and position < first + len(record["keys"]), "PositionUnavailable")
    indices = range(start - first, position + 1 - first)
    if allow is not None:
        indices = sorted(p - first for p in allow if start <= p <= position)
    _require(indices, "EmptyMask")
    values, output = record["values"], []
    for head in range(heads):
        base = head // (heads // groups) * dim
        scores = _scores(record, row["query"], head * dim, base, indices)
        maximum = max(scores)
        weights = [math.exp(score - maximum) for score in scores]
        mass = math.fsum(weights)
        for lane in range(base, base + dim):
            total = math.fsum(weight * values[i][lane] for i, weight in zip(indices, weights))
            output.append(total / mass)
    return output


def _trace(record, end, queries):
    # Only the first head's first unnormalized lane is instrumented. Keep the
    # reference recurrence separate from the observed (exact) empty-tile carry.
    fields = ("maximum", "mass", "numerator")
    errors = ("OnlineMaximum", "OnlineMass", "OnlineNumerator")
    reference = [(0.0, 0.0, 0.0)] * len(queries)
    observed = reference.copy()
    for tile, first, stop, masks in _panels(record, end, record["window"], queries):
        states = _array(tile.get("states"), "TileCoverage")
        _require(len(states) == len(queries), "TileCoverage")
        for r, mask in enumerate(masks):
            state = _record(states[r], "TileCoverage", set(fields))
            actual = tuple(state[key] for key in fields)
            _require(all(map(_finite, actual)), "NonFinite")
            if not mask:
                _require(all(map(_unchanged, actual, observed[r])), "EmptyTileState")
                continue
            indices = [p - record["first_key"] for p in range(first, stop) if mask & (1 << (p - first))]
            scores = _scores(record, record["rows"][r]["query"], 0, 0, indices)
            previous, mass, numerator = reference[r]
            peak = max(scores)
            if mass:
                peak = max(peak, previous)
                factor = math.exp(previous - peak)
                mass *= factor
                numerator *= factor
            weights = [math.exp(score - peak) for score in scores]
            mass += math.fsum(weights)
            numerator += math.fsum(w * record["values"][i][0] for i, w in zip(indices, weights))
            reference[r] = peak, mass, numerator
            for value, expected, reason in zip(actual, reference[r], errors):
                _require(_close(value, expected), reason)
            observed[r] = actual


def _append(record, planes, layout, start, end):
    """Publish only committed pairs into the two physical little-endian images."""
    for p in range(start, end):
        offset = p % record["capacity"] * layout.size
        i = p - record["first_key"]
        layout.pack_into(planes[0], offset, *record["keys"][i])
        layout.pack_into(planes[1], offset, *record["values"][i])
    return dict(next_position=end, k=hashlib.sha256(planes[0]).hexdigest(), v=hashlib.sha256(planes[1]).hexdigest())


def _attempt(turn, previous, start, end):
    request, completion = _ticket(turn)
    _require(request["start_position"] == start, "PositionConflict")
    stop = start + request["valid_tokens"]
    _require(stop <= end, "PositionUnavailable")
    if previous is not None:
        for key in ("session_id", "epoch", "plan_id", "sequence_id"):
            _require(request[key] == previous[key], "StaleCompletion")
        for key in ("request_id", "generation"):
            _require(request[key] > previous[key], "StaleCompletion")
        _require(request["cancel_token"] > previous["cancel_token"], "CancellationToken")
    _require(request["sequence_no"] == (previous["sequence_no"] + 1 if previous else 1), "StaleCompletion")

    events = _array(turn.get("events"), "AppendCoverage")
    commits = sum(_record(event, "AppendCoverage").get("op") == "commit" for event in events)
    _require(commits <= 1, "DuplicateCommit")
    _require(len(events) >= 2 and events[-2] == {"op": "drain"}, "UndrainedAppend")
    staged = len(events) - 2
    if completion["status"] == "Cancelled":
        _require(events[-1] == {"op": "discard"} and not commits and _same(completion["end_position"], start)
                 and turn.get("output") == [] and turn.get("repeat") == [], "CancelledPublication")
        _require(staged and _identical(events[-3], {"op": "cancel", "token": request["cancel_token"]}),
                 "CancellationToken")
        staged -= 1
        _require(staged <= 2 * request["valid_tokens"], "AppendCoverage")
        stop = start
    else:
        _expect(completion, {"status": "ok", "end_position": stop}, "PositionConflict")
        _require(events[-1] == {"op": "commit"} and staged == 2 * request["valid_tokens"], "AppendCoverage")
    for i in range(staged):
        expected = {"op": "stage_v" if i % 2 else "stage_k", "position": start + i // 2}
        _require(_identical(events[i], expected), "AppendCoverage")
    return request, stop


def validate_case(record):
    """Check independently computed dense outputs, optional traces and transactional cache state."""
    _envelope(record, "case")
    shape = _array(record.get("shape"), "InvalidShape")
    _require(len(shape) == 3 and all(type(n) is int and n > 0 for n in shape), "InvalidShape")
    heads, groups, dim = shape
    _require(heads % groups == 0 and _same(record.get("tile_keys"), _TILE), "InvalidShape")
    _require(_finite(record.get("scale")), "NonFinite")
    _require(record["scale"] > 0 and "window" in record, "InvalidShape")
    first = _uint(record.get("first_key"), reason="PositionUnavailable")
    end = first + len(_array(record.get("keys"), "PositionUnavailable"))
    _history(record, record["window"], end)
    _require(len(_array(record.get("values"), "PositionUnavailable")) == end - first, "PositionUnavailable")
    for plane in (record["keys"], record["values"]):
        for vector in plane:
            _vector(vector, groups * dim, "InvalidShape")

    rows = _array(record.get("rows"), "OutputShape")
    _require(rows, "OutputShape")
    queries, dense = [], []
    start = record["prefix"]
    for row in rows:
        _record(row, "InvalidShape", {"position", "query", "allow"})
        position = _uint(row["position"], reason="PositionUnavailable")
        _require(start <= position < end, "PositionUnavailable")
        _vector(row["query"], heads * dim, "InvalidShape")
        queries.append((position, _allow(row["allow"])))
        dense.append(_dense(record, row))
        start = position + 1
    if _array(record.get("tiles"), "TileCoverage"):
        _trace(record, end, queries)

    cpu = _record(record.get("cpu"), "CpuOutputMismatch")
    _expect(cpu, {"kind": "synthetic"}, "SyntheticEvidence")
    _require(len(_array(cpu.get("output"), "CpuOutputMismatch")) == len(rows), "CpuOutputMismatch")
    for actual, expected in zip(cpu["output"], dense):
        _vector(actual, len(expected), "CpuOutputMismatch")
        _require(all(map(_close, actual, expected)), "CpuOutputMismatch")

    layout = struct.Struct(f"<{groups * dim}f")
    planes = (bytearray(layout.size * record["capacity"]), bytearray(layout.size * record["capacity"]))
    position = record["prefix"]
    image = _append(record, planes, layout, first, position)
    _require(_identical(record.get("initial_cache"), image), "CacheMismatch")
    commits = cancelled = checked = 0
    maximum, divergence, previous = 0.0, None, None
    for turn in _array(record.get("turns"), "AppendCoverage"):
        _record(turn, "AppendCoverage")
        previous, stop = _attempt(turn, previous, position, end)
        if stop == position:
            _require(_identical(turn.get("cache"), image), "CancelledCacheMutation")
            cancelled += 1
            continue
        image = _append(record, planes, layout, position, stop)
        _require(_identical(turn.get("cache"), image), "CacheMismatch")
        output = _array(turn.get("output"), "OutputShape")
        repeat = _array(turn.get("repeat"), "OutputShape")
        first_row = checked
        while checked < len(rows) and queries[checked][0] < stop:
            checked += 1
        _require(len(output) == len(repeat) == checked - first_row, "OutputShape")
        for i, (actual, replay) in enumerate(zip(output, repeat), first_row):
            _vector(actual, heads * dim, "OutputShape")
            _vector(replay, heads * dim, "OutputShape")
            _require(all(map(_unchanged, actual, replay)), "NondeterministicOutput")
            for lane, (value, reference) in enumerate(zip(actual, dense[i])):
                _require(_close(value, reference), "OutputMismatch")
                error = abs(value - reference)
                if error and divergence is None:
                    divergence = [queries[i][0], lane]
                maximum = max(maximum, error)
        position = stop
        commits += 1
    _require(position == end, "AppendCoverage")
    _require(_identical(cpu.get("cache"), image), "CpuCacheMismatch")
    return dict(dense=dense, rows=checked, checked_values=checked * heads * dim, commits=commits,
                cancelled=cancelled, committed_position=position, oldest_key=max(0, position - record["capacity"]),
                traced_tiles=len(record["tiles"]), max_abs_error=maximum, first_divergence=divergence)


# Graph evidence is a separate, fixed-shape workload. Projection captures are
# stimuli, not enough information to reconstruct or authenticate model weights.
_OPS = {
    "operator_rms": (["hidden"], "normalized"),
    "attn_q": (["normalized"], "q"),
    "attn_k": (["normalized"], "k"),
    "attn_v": (["normalized"], "v"),
    "attn_gate": (["normalized"], "logits"),
    "q_rms": (["q"], "qn"),
    "k_rms": (["k"], "kn"),
    "rope": (["qn", "kn"], "rotated_qk"),
    "append": (["rotated_qk.k", "v"], "cache"),
    "attention": (["rotated_qk.q", "cache"], "attended"),
    "head_gate": (["attended", "logits"], "gated"),
    "attn_output": (["gated"], "projected"),
    "post_rms": (["projected"], "post"),
    "add": (["hidden", "post"], "residual"),
}
_NORMS = {"operator_rms": _WIDTH, "q_rms": _DIM, "k_rms": _DIM, "post_rms": _WIDTH}
_PROJECTIONS = {"attn_q": _WIDTH, "attn_k": _GROUPS * _DIM, "attn_v": _GROUPS * _DIM,
                "attn_gate": _HEADS, "attn_output": _WIDTH}


def _config(index):
    # Both schedules have 64 split-half pairs. Full layers leave the second
    # half of those pairs unchanged, without compressing the frequency grid.
    if index % 4 == 2:
        return "full", None, 0.5, 1_000_000
    return "sliding", _WINDOW, 1.0, 10_000


def _contract(record):
    _envelope(record, "executor")
    _expect(record, {"decision": "BLOCKED"}, "SyntheticEvidence")
    _expect(record, {"dropped_events": 0}, "IncompleteTrace")
    model = _record(record.get("model"), "ModelMismatch")
    _expect(model, {"format": "Q8_0", "sha256": _MODEL["model_sha256"], "bytes": _MODEL["model_bytes"]},
            "ModelMismatch")
    _expect(model, {"width": _WIDTH, "query_heads": _HEADS, "kv_heads": _GROUPS, "head_dim": _DIM,
                    "gate_outputs": _HEADS, "norm_epsilon": _EPSILON}, "AttentionGeometry")
    _expect(_record(record.get("historical"), "HistoricalMismatch"),
            {"tokens": _TOKENS, "m": _HEADS, "k": _WIDTH, "gate_calls": len(_LAYERS), "gate_wall_us": 32814},
            "HistoricalMismatch")
    session = _record(record.get("session"), "PlanBinding")
    _expect(session, {"version": 1, "arch": 75, "max_tokens": 512, "max_position": _CONTEXT}, "PlanBinding")
    for key in ("session_id", "epoch"):
        _uint(session.get(key), positive=True, reason="PlanBinding")
    route = _record(record.get("route"), "RouteMismatch")
    primitive = _record(record.get("primitive"), "PrimitiveMismatch")
    _require(route.get("overlap") is False and primitive.get("gate") != "C3.HVX", "AsynchronousRoute")
    _require(primitive.get("gate") != "C3.INT" and "scale_group" not in primitive
             and all(primitive.get(key) != "w8a8" for key in ("qk", "pv")), "QuantizedAttention")
    _expect(route, {"intermediates": "fp32"}, "PrecisionMismatch")
    _expect(primitive, {"qk": "fp32", "pv": "fp32", "softmax": "fp32", "accumulation": "fp32"},
            "PrecisionMismatch")
    _expect(route, {"requested": "graph-sync-fp32", "selected": "graph-sync-fp32", "reported": "graph-sync-fp32",
                    "transport": "bounded_rpc", "fallback": None}, "RouteMismatch")
    _expect(primitive, {"gate": "C2", "revision": "ecbd33ee1ddd", "method": "0x0a050200", "kernel": "ATN1",
                        "tile_keys": _TILE, "query_rows": 4}, "PrimitiveMismatch")
    _require(_identical(record.get("projection_revisions"), {"HMI1": "e75dcd924960", "HVX1": "9d39fe899c25"}),
             "PrimitiveMismatch")


def _operators(layer, local):
    ops = _array(layer.get("ops"), "OperatorOrder")
    _require(len(ops) == len(_OPS), "OperatorOrder")
    for op, name in zip(ops, _OPS):
        _expect(_record(op, "OperatorOrder"), {"op": name}, "OperatorOrder")
    digest = ops[0].get("output_sha256")
    _require(type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest), "InputBinding")
    dispatch = {}
    for op in ops:
        name = op["op"]
        inputs, output = _OPS[name]
        _expect(op, {"device": "cdsp", "status": 0}, "RouteMismatch")
        _require(op.get("inputs") == inputs and op.get("output") == output, "InputBinding")
        if name in _NORMS:
            _expect(op, {"width": _NORMS[name]}, "NormWidth")
        elif name in _PROJECTIONS:
            _expect(op, {"m": _PROJECTIONS[name], "k": _WIDTH, "n": _TOKENS}, "ProjectionShape")
            _expect(op, {"weight": f"blk.{layer['index']}.{name}.weight"}, "ProjectionBinding")
            if name != "attn_output":
                _expect(op, {"input_sha256": digest}, "InputBinding")
            tag = "HVX1" if name == "attn_gate" and local else "HMI1"
            _expect(op, {"tag": tag}, "GateDispatch")
            dispatch[name] = _uint(op.get("dispatch"), positive=True, reason="GateDispatch")
        elif name == "rope":
            _expect(op, {"first_position": 0}, "RotaryMismatch")
        elif name == "attention":
            _expect(op, {"kernel": "ATN1", "scale": _f32(1 / math.sqrt(_DIM))}, "PrimitiveMismatch")
        elif name == "head_gate":
            _expect(op, {"function": "sigmoid", "axis": "query_head", "broadcast": _DIM}, "HeadGate")
    qkv, gate = dispatch["attn_q"], dispatch["attn_gate"]
    _require(qkv == dispatch["attn_k"] == dispatch["attn_v"] and (gate != qkv) == local
             and dispatch["attn_output"] not in (qkv, gate), "GateDispatch")
    return digest, _vector(ops[4].get("logits"), _HEADS, "GateParity")


def _run(run, session, bindings):
    _expect(run, {"clock": "HAP_perf_get_time_us"}, "TimingBoundary")
    _expect(run, {"data_submissions": 1}, "SubmissionCount")
    request, completion = _ticket(run)
    _expect(request, {"session_id": session["session_id"], "epoch": session["epoch"]}, "PlanBinding")
    _expect(request, {"start_position": 0, "valid_tokens": _TOKENS, "sequence_no": 1}, "UnmatchedWorkload")
    _expect(completion, {"status": "ok", "end_position": _TOKENS}, "StaleCompletion")
    _expect(_record(run.get("registration"), "PlanBinding"),
            {"host_plan_id": request["plan_id"], "dsp_plan_id": request["plan_id"], "epoch": session["epoch"],
             "host_rc": 0, "dsp_rc": 0}, "PlanBinding")
    layers = _array(run.get("layers"), "LayerCoverage")
    _require(len(layers) == len(_LAYERS), "LayerCoverage")
    total = last = 0
    for index, layer in zip(_LAYERS, layers):
        kind, window, fraction, theta = _config(index)
        _expect(_record(layer, "LayerCoverage"), {"index": index, "kind": kind}, "LayerCoverage")
        _expect(layer, {"window": window}, "WindowMismatch")
        rope = _record(layer.get("rope"), "RotaryLayout")
        _expect(rope, {"layout": "rotate_half", "pairs": _DIM // 2}, "RotaryLayout")
        _expect(rope, {"fraction": fraction}, "RotaryFraction")
        _expect(rope, {"theta": theta}, "RotaryTheta")
        ready = _uint(layer.get("ready_us"), 32, reason="TimingBoundary")
        fenced = _uint(layer.get("fenced_us"), 32, reason="TimingBoundary")
        _require(last <= ready < fenced, "TimingBoundary")
        total += fenced - ready
        last = fenced
        digest, logits = _operators(layer, run["variant"] == "local_hvx")
        if index in bindings:
            expected_digest, expected_logits = bindings[index]
            _require(digest == expected_digest, "InputBinding")
            _require(all(map(_close, logits, expected_logits)), "GateParity")
        else:
            bindings[index] = digest, logits
    return total


def _comparison(record):
    runs = _array(record.get("runs"), "ComparisonCoverage")
    _require(len(runs) == 2, "ComparisonCoverage")
    timings, bindings = {}, {}
    for run in runs:
        variant = _record(run, "ComparisonCoverage").get("variant")
        _require(variant in ("joint", "local_hvx") and variant not in timings, "ComparisonCoverage")
        tokens = _array(run.get("input_ids"), "UnmatchedWorkload")
        _require(len(tokens) == _TOKENS and all(type(t) is int and t >= 0 for t in tokens), "UnmatchedWorkload")
        _require(tokens == runs[0]["input_ids"], "UnmatchedWorkload")
        timings[variant] = _run(run, record["session"], bindings)
    a, b = (run["request"] for run in runs)
    _require(a["plan_id"] != b["plan_id"], "PlanBinding")
    _require(all(a[key] != b[key] for key in ("sequence_id", "request_id", "generation", "cancel_token")),
             "StaleCompletion")
    return timings, bindings


def _rms(sample, source, weight, result, width):
    values = _vector(sample.get(source), width, "NormMismatch")
    weights = _vector(sample.get(weight), width, "NormMismatch")
    normalized = _vector(sample.get(result), width, "NormMismatch")
    inverse = 1 / math.sqrt(math.fsum(x * x for x in values) / width + _EPSILON)
    _require(all(_close(y, x * inverse * w) for x, w, y in zip(values, weights, normalized)), "NormMismatch")
    return normalized


def _f32(value):
    return _FLOAT.unpack(_FLOAT.pack(value))[0]


def _rotary(sample):
    _, _, fraction, theta = _config(sample["layer"])
    pairs = _DIM // 2
    for role in ("q", "k"):
        norm = _rms(sample, role, role + "_weight", role + "_norm", _DIM)
        rotated = _vector(sample.get("rotated_" + role), _DIM, "RotaryMismatch")
        for j in range(pairs):
            a, b = norm[j], norm[j + pairs]
            if j < pairs * fraction:
                angle = sample["position"] * theta ** (-j / pairs)
                c, s = _f32(math.cos(angle)), _f32(math.sin(angle))
                a, b = _f32(a * c) - _f32(b * s), _f32(a * s) + _f32(b * c)
            _require(_close(rotated[j], a) and _close(rotated[j + pairs], b), "RotaryMismatch")
    for role, source in (("k", "rotated_k"), ("v", "v")):
        values = _vector(sample.get(source), _DIM, "AppendMismatch")
        appended = _vector(sample.get("appended_" + role), _DIM, "AppendMismatch")
        _require(all(map(_unchanged, appended, values)), "AppendMismatch")


def _layer_drift(actual, reference):
    if max(map(abs, reference)) <= 1e-5:
        _require(all(abs(a - b) <= 1e-5 for a, b in zip(actual, reference)), "LayerDrift")
        return
    ref_sq = math.fsum(x * x for x in reference)
    actual_sq = math.fsum(x * x for x in actual)
    delta_sq = math.fsum((x - y) ** 2 for x, y in zip(actual, reference))
    dot = math.fsum(x * y for x, y in zip(actual, reference))
    _require(actual_sq and delta_sq <= 0.02 ** 2 * ref_sq and dot >= 0.999 * math.sqrt(ref_sq * actual_sq),
             "LayerDrift")


def _captures(record, bindings):
    captures = _array(record.get("captures"), "LayerCoverage")
    _require(len(captures) == 2, "LayerCoverage")
    for index, sample in zip(_LAYERS, captures):
        _expect(_record(sample, "LayerCoverage"), {"layer": index, "position": _TOKENS - 1}, "LayerCoverage")
        normalized = _rms(sample, "hidden", "operator_weight", "normalized", _WIDTH)
        digest, expected = bindings[index]
        _require(hashlib.sha256(struct.pack(f"<{_WIDTH}f", *normalized)).hexdigest() == digest, "InputBinding")
        _rotary(sample)
        logits = _vector(sample.get("logits"), _HEADS, "GateParity")
        _require(all(map(_close, logits, expected)), "GateParity")
        attended = _array(sample.get("attended"), "GateMismatch")
        gated = _array(sample.get("gated"), "GateMismatch")
        _require(len(attended) == len(gated) == _HEADS, "GateMismatch")
        for logit, pair, actual in zip(logits, attended, gated):
            _vector(pair, 2, "GateMismatch")
            _vector(actual, 2, "GateMismatch")
            exp = math.exp(-abs(logit))
            sigmoid = (exp if logit < 0 else 1) / (1 + exp)
            _require(all(_close(y, x * sigmoid) for x, y in zip(pair, actual)), "GateMismatch")
        post = _rms(sample, "projected", "post_weight", "post", _WIDTH)
        residual = _vector(sample.get("residual"), _WIDTH, "ResidualMismatch")
        _require(all(_close(y, x + z) for x, z, y in zip(sample["hidden"], post, residual)), "ResidualMismatch")
        _layer_drift(residual, _vector(sample.get("cpu_residual"), _WIDTH, "LayerDrift"))
    return len(captures)


def _ranges(block, first, stop):
    # A panel can straddle both a ring wrap and the private staging boundary.
    stride, guard = _GROUPS * _DIM * _FLOAT.size, 128
    spans = []
    while first < stop:
        if first < block["prefix"]:
            slot = first % block["capacity"]
            limit = min(stop, block["prefix"], first + block["capacity"] - slot)
            source = "ring"
        else:
            slot, limit, source = first - block["prefix"], stop, "stage"
        spans.append(dict(source=source, offset=guard + slot * stride, bytes=(limit - first) * stride))
        first = limit
    return spans


def _consumers(tile, masks, first, stop, evicted, last_use, retired):
    groups = _array(tile.get("groups"), "GqaBinding")
    _require(len(groups) == _GROUPS, "GqaBinding")
    reads = sum(mask.bit_count() for mask in masks)
    per_group = _HEADS // _GROUPS
    for kv, group in enumerate(groups):
        heads = list(range(kv * per_group, (kv + 1) * per_group))
        _expect(_record(group, "GqaBinding"), {"kv": kv, "heads": heads}, "GqaBinding")
        _expect(group, {"key_reads": reads, "value_reads": reads}, "KvReuse")
    issued = _uint(tile.get("issued"), reason="DmaFence")
    visible = _uint(tile.get("visible"), reason="DmaFence")
    finished = _uint(tile.get("retired"), reason="DmaFence")
    _require(retired < issued < visible < finished, "DmaFence")
    times = _array(tile.get("last_reads"), "DmaFence")
    _require(len(times) == len(masks), "DmaFence")
    for mask, at in zip(masks, times):
        if not mask:
            _require(at is None, "DmaFence")
            continue
        _require(visible < _uint(at, reason="DmaFence") < finished, "DmaFence")
        # Only the old owners of the slots about to be published can be lost.
        for i, key in enumerate(evicted):
            if first <= key < stop and mask & (1 << (key - first)):
                last_use[i] = max(last_use[i], at)
    return finished


def _block(block, window):
    prefix = _uint(block.get("prefix"), reason="PositionUnavailable")
    n = _uint(block.get("rows"), positive=True, reason="RowVisibility")
    _require(n <= 4, "RowVisibility")
    end = prefix + n
    _history(block, window, end)
    allow = _array(block.get("allow"), "RowVisibility")
    _require(len(allow) == n, "RowVisibility")
    queries = [(p, _allow(keys)) for p, keys in enumerate(allow, prefix)]
    size = n * _HEADS * _TILE * _FLOAT.size
    panel = dict(domain="vtcm", shape=[n, _HEADS, _TILE], bytes=size)
    _require(_identical(block.get("score_allocations"), {"panel": panel}), "QuadraticScores")
    evicted = range(prefix - block["capacity"], end - block["capacity"])
    last_use = [-1] * n
    seen = [False] * n
    retired = -1
    union = transferred = fences = 0
    for tile, first, stop, masks in _panels(block, end, window, queries):
        bits = 0
        for i, mask in enumerate(masks):
            seen[i] |= bool(mask)
            bits |= mask
        union += bits.bit_count()
        spans = _ranges(block, first, stop)
        _require(_identical(tile.get("k"), spans) and _identical(tile.get("v"), spans), "DmaRange")
        transferred += sum(span["bytes"] for span in spans)
        fences += len(spans)
        retired = _consumers(tile, masks, first, stop, evicted, last_use, retired)
    _require(all(seen), "EmptyMask")
    _expect(block, {"k_bytes": transferred, "v_bytes": transferred}, "DmaBytes")
    _expect(block, {"k_fences": fences, "v_fences": fences}, "DmaFence")
    writes = _array(block.get("writes"), "AppendBinding")
    _require(len(writes) == n, "AppendBinding")
    for i, write in enumerate(writes):
        p = prefix + i
        _expect(_record(write, "AppendBinding"), {"position": p, "slot": p % block["capacity"]}, "AppendBinding")
        _require(_uint(write.get("at"), reason="EarlyOverwrite") > last_use[i], "EarlyOverwrite")
    return union, transferred, fences, size


def validate_executor_evidence(record):
    """Reconcile two synthetic graph runs and separate panel diagnostics, never promote them."""
    _contract(record)
    timings, bindings = _comparison(record)
    matched = _captures(record, bindings)
    blocks = _array(record.get("blocks"), "LayerCoverage")
    _require(len(blocks) == 2, "LayerCoverage")
    visible, kinds = [], set()
    transferred = fences = peak = 0
    for block in blocks:
        index = _record(block, "LayerCoverage").get("layer")
        _require(type(index) is int and index in _LAYERS, "LayerCoverage")
        kind, window, _, _ = _config(index)
        _require(kind not in kinds, "LayerCoverage")
        kinds.add(kind)
        union, count, completed, size = _block(block, window)
        visible.append(union)
        transferred += count
        fences += completed
        peak = max(peak, size)
    return dict(decision="BLOCKED", promoted=False, full_layers=[i for i in _LAYERS if _config(i)[0] == "full"],
                sliding_layers=[i for i in _LAYERS if _config(i)[0] == "sliding"], gate_calls_per_run=len(bindings),
                historical_gate_us=record["historical"]["gate_wall_us"], qkv_gate_us=timings, matched_captures=matched,
                visible_union=visible, k_bytes=transferred, v_bytes=transferred, k_fences=fences, v_fences=fences,
                peak_score_bytes=peak)

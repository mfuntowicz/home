"""Offline H5.2D FP32 replay. Synthetic observations never establish hardware execution."""

import math
import re
import struct

if __package__:
    from .h5_mapping import _array, _expect, _identical, _record, _require, _same, _uint
    from .h5_session import _M6, validate_executor_trace
else:
    from h5_mapping import _array, _expect, _identical, _record, _require, _same, _uint
    from h5_session import _M6, validate_executor_trace


__all__ = ["validate_case", "validate_executor_evidence"]

_VARIANT = "hvx-fp32-v2"
_PRECISION = {"intermediate": "fp32", "accumulation": "fp32"}
_COMMON = {"schema", "kind", "promoted", "dropped_events", "host_clock", "dsp_clock"}
_CLOCKS = {"host_clock": ("CLOCK_MONOTONIC", 64, "ns", 1000),
           "dsp_clock": ("HAP_perf_get_time_us", 32, "us", 1)}


def _envelope(record, schema):
    _record(record, "EvidenceMismatch")
    _expect(record, {"schema": schema}, "EvidenceMismatch")
    _expect(record, {"kind": "synthetic"}, "SyntheticBoardClaim")
    _expect(record, {"promoted": False}, "PromotionForbidden")
    _expect(record, {"dropped_events": 0}, "DroppedEvents")
    for key, (source, bits, unit, rate) in _CLOCKS.items():
        clock = _record(record.get(key), "ClockSource", {"source", "unit", "bits", "ticks_per_us"})
        _expect(clock, {"source": source, "bits": bits}, "ClockSource")
        _expect(clock, {"unit": unit, "ticks_per_us": rate}, "ClockUnit")


# Round after each operation, including the reciprocal and integer-to-float
# conversion. Never compare via float equality (in particular, +0 versus -0).
_FLOAT = struct.Struct(">f")
_ZERO = "00000000"


def _number(bits, reason):
    _require(type(bits) is str and re.fullmatch("[0-9a-f]{8}", bits), reason)
    value = _FLOAT.unpack(bytes.fromhex(bits))[0]
    _require(math.isfinite(value), reason)
    return value


def _f32(value):
    try:
        return _FLOAT.unpack(_FLOAT.pack(value))[0]
    except OverflowError:
        return math.copysign(math.inf, value)


def _word(value):
    # Only diagnostic taps can contain a NaN. Its payload is not meaningful.
    return "7fc00000" if math.isnan(value) else _FLOAT.pack(value).hex()


def _runs(row, width):
    runs = []
    for run in _array(row["runs"], "GroupBounds"):
        _require(len(_array(run, "GroupBounds")) == 3, "GroupBounds")
        start, count, value = run
        _require(type(start) is int and type(count) is int and 0 <= start < start + count <= width, "GroupBounds")
        runs.append((start, start + count, value))
    return runs


def _activation(row, runs):
    codes = _array(row["codes"], "ActivationCodeMismatch")
    _require(len(codes) == len(runs), "ActivationCodeMismatch")
    peak = 0.0
    for i, (start, end, bits) in enumerate(runs):
        value = _number(bits, "NonFiniteInput")
        peak = max(peak, abs(value))
        runs[i] = start, end, value
    dx = _f32(peak / 127)
    inv = _f32(1 / dx) if dx else 0.0
    _require(math.isfinite(inv), "NonFiniteInput")
    for i, (start, end, value) in enumerate(runs):
        delta = round(_f32(value * inv))
        _require(_same(codes[i], 128 + delta) and -128 <= delta <= 127, "ActivationCodeMismatch")
        runs[i] = start, end, delta
    return dx, runs


def _weight(row, runs):
    dw = _number(row["dw"], "NonFiniteWeight")
    _require(dw >= 0, "InvalidWeightScale")
    total = 0
    for start, end, code in runs:
        _require(type(code) is int and -128 <= code <= 127, "InvalidWeightCode")
        _require(dw or code == 0, "InvalidWeightScale")
        total += (end - start) * code
    return dw, runs, total


def _rows(rows, axis, limit, widths, convert):
    result = {}
    fields = {axis, "group", "runs", "codes" if axis == "token" else "dw"}
    for row in _array(rows, "MissingCapture"):
        _record(row, "MissingIntermediate", fields)
        group, index = row["group"], row[axis]
        _require(type(group) is int and 0 <= group < len(widths), "GroupBounds")
        _require(type(index) is int and 0 <= index < limit, "InvalidPadding")
        _require((group, index) not in result, "GroupBounds")
        runs = _runs(row, widths[group])
        result[group, index] = convert(row, runs)
        # Codes correspond to the original run order. Sort only the private
        # intervals, after binding the codes, for a linear sparse dot product.
        runs.sort()
        for i in range(1, len(runs)):
            _require(runs[i - 1][1] <= runs[i][0], "GroupBounds")
    return result


def _raw(x, w, bias):
    # Every K position starts with unsigned code 128. Add only the deviations
    # over intersecting runs, without materializing either dense operand.
    value = bias
    i = j = 0
    while i < len(x) and j < len(w):
        a, b, delta = x[i]
        c, d, code = w[j]
        value += max(0, min(b, d) - max(a, c)) * delta * code
        if b <= d:
            i += 1
        if d <= b:
            j += 1
    return value


_PLANES = ("raw", "corrected", "scale", "term", "acc")
_META = {"dx": 64, "dw": 32, "sum_w": 32, "bias": 32}
_GROUP = {"group", "k0", "width", "zero_point", "finite", *_META, *_PLANES}
_TILE = {"op_id", "tile", "m0", "n0", "mr", "nr", "groups"}


def _match(pair, key, i, expected, reason):
    _require(_same(pair[0][key][i], expected) and _same(pair[1][key][i], expected), reason)


def _metadata(pair, g, width, xs, ws):
    nr, mr = len(xs), len(ws)
    for group in pair:
        _record(group, "MissingIntermediate", _GROUP)
        _expect(group, {"group": g, "k0": 2048 * g, "width": width}, "GroupCoverage")
        _expect(group, {"zero_point": 128}, "ZeroPointMismatch")
        for key in (*_META, *_PLANES):
            size = _META.get(key, mr * nr)
            _require(len(_array(group[key], "IntermediateCoverage")) == size, "IntermediateCoverage")
    for key, size in _META.items():
        for i in range(nr if key == "dx" else mr, size):
            _match(pair, key, i, _ZERO if key in ("dx", "dw") else 0, "InvalidPadding")
    for r, (dx, _) in enumerate(xs):
        _match(pair, "dx", r, _word(dx), "ActivationScaleMismatch")
    for c, (dw, _, total) in enumerate(ws):
        _match(pair, "dw", c, _word(dw), "WeightScaleMismatch")
        _match(pair, "sum_w", c, total, "WeightSumMismatch")
        _match(pair, "bias", c, 128 * total, "BiasMismatch")


def _tile(tiles, op, index, m, n, m0, n0, widths, x, w):
    mr, nr = min(32, m - m0), min(64, n - n0)
    for tile in tiles:
        _record(tile, "TileCoverage", _TILE)
        _expect(tile, {"op_id": op}, "BindingMismatch")
        _expect(tile, {"tile": index, "m0": m0, "n0": n0}, "TileCoverage")
        _expect(tile, {"mr": mr, "nr": nr}, "InvalidTail")
        _require(len(_array(tile["groups"], "GroupCoverage")) == len(widths), "GroupCoverage")
    acc = [0.0] * (mr * nr)
    first = None
    for g, width in enumerate(widths):
        pair = tiles[0]["groups"][g], tiles[1]["groups"][g]
        xs = [x.get((g, n0 + r), (0.0, ())) for r in range(nr)]
        ws = [w.get((g, m0 + c), (0.0, (), 0)) for c in range(mr)]
        _metadata(pair, g, width, xs, ws)
        finite = True
        for r, (dx, codes) in enumerate(xs):
            for c, (dw, weights, total) in enumerate(ws):
                i = r * mr + c
                bias = 128 * total
                raw = _raw(codes, weights, bias)
                dot = raw - bias
                scale = _f32(dx * dw)
                term = _f32(_f32(dot) * scale)
                acc[i] = _f32(acc[i] + term)
                _match(pair, "raw", i, raw, "RawMismatch")
                _match(pair, "corrected", i, dot, "CorrectedMismatch")
                _match(pair, "scale", i, _word(scale), "ScaleMismatch")
                _match(pair, "term", i, _word(term), "TermMismatch")
                _match(pair, "acc", i, _word(acc[i]), "AccumulatorMismatch")
                if not math.isfinite(acc[i]):
                    # Non-finites propagate. Pick the first stage in this lane,
                    # then order faults by finish's four-token strip traversal.
                    finite = False
                    stage = "scale" if not math.isfinite(scale) else "term" if not math.isfinite(term) else "acc"
                    fault = r // 4, g, r, c, stage
                    if first is None or fault < first:
                        first = fault
        for group in pair:
            _require(group["finite"] is finite, "FiniteMismatch")
    if first is not None:
        _, g, r, c, stage = first
        return dict(op_id=op, tile=index, group=g, index=(n0 + r) * m + m0 + c, stage=stage)


def _replay(record, op, m, n, widths):
    source = _record(record["source"], "MissingCapture", {"x", "w"})
    x = _rows(source["x"], "token", n, widths, _activation)
    w = _rows(source["w"], "channel", m, widths, _weight)
    tap = _record(record["tap"], "MissingCapture", {"version", "timed", "tiles"})
    _expect(tap, {"version": 1}, "MissingCapture")
    _expect(tap, {"timed": False}, "TimedCapture")
    tiles = _array(tap["tiles"], "MissingCapture")
    candidate = _array(record["candidate"].get("tiles"), "MissingCapture")
    _require(len(tiles) == len(candidate), "TileCoverage")
    packs = (n + 63) // 64
    for i, pair in enumerate(zip(tiles, candidate)):
        slab, pack = divmod(i, packs)
        _require(32 * slab < m, "TileCoverage")
        first = _tile(pair, op, i, m, n, 32 * slab, 64 * pack, widths, x, w)
        if first is not None:
            _require(i + 1 == len(tiles), "TileCoverage")
            return first
    _require(len(tiles) == ((m + 31) // 32) * packs, "TileCoverage")
    return None


def _memory(candidate, tiles, m):
    _expect(candidate, {"fenced": True}, "DrainRequired")
    _expect(candidate, {"input_changed_bytes": 0}, "InputMutation")
    _expect(candidate, {"weight_changed_bytes": 0}, "WeightMutation")
    guards = _array(candidate.get("guards"), "GuardCoverage")
    _require(len(guards) == 2, "GuardCoverage")
    _require(guards == ["a5" * 128, "5a" * 128], "GuardChanged")
    stores = _array(candidate.get("stores"), "StoreCoverage")
    _require(len(stores) == sum(tile["nr"] for tile in tiles), "StoreCoverage")
    i = 0
    for tile in tiles:
        for token in range(tile["n0"], tile["n0"] + tile["nr"]):
            offset = 4 * (token * m + tile["m0"])
            _require(_same(stores[i], [offset, 4 * tile["mr"]]), "InvalidStore")
            i += 1


def _output(output, tiles, op, m, n, reason):
    # Compare in logical [N,M] order to the independently verified final taps.
    # No second full projection buffer, and no reliance on equal final replies.
    packs = (n + 63) // 64
    for token in range(n):
        pack, row = divmod(token, 64)
        for i in range(pack, len(tiles), packs):
            tile = tiles[i]
            acc = tile["groups"][-1]["acc"]
            start = token * m + tile["m0"]
            for c in range(tile["mr"]):
                index = start + c
                if output[index] != acc[row * tile["mr"] + c]:
                    _number(output[index], "NonFiniteOutput")
                    raise ValueError(f"{reason}:{op}:{index}")


_ROUTE = {"device": "cdsp", "implementation": "hmx.w8", "mode": 7, "epilogue": _VARIANT,
          "explicit_dma": False, **_PRECISION}
_RESULT = {"op_id", "status", "tag", "checked", "output"}
_CANDIDATE = _ROUTE.keys() | _RESULT | {"validation", "fenced", "cached_bytes", "input_changed_bytes",
                                        "weight_changed_bytes", "tiles", "stores", "sticky", "finite",
                                        "published_bytes", "guards"}


def validate_case(record):
    """Replay both untimed captures, accepting a contained first fault but no partial publication."""
    _envelope(record, "h5.2d.case.v1")
    _record(record, "MissingCapture", _COMMON | {"op_id", "packing", "comparison", "panels", "shape", "source",
                                                 "method6", "tap", "candidate"})
    _expect(record, {"comparison": "fp32-bitwise", "panels": 1}, "RouteMismatch")
    _require(_identical(record["packing"], {"dtype": "Q8_0", "revision": 1, "transform": 0, "scale_group": 2048}),
             "PackingMismatch")
    op = _uint(record["op_id"], 32, reason="BindingMismatch")
    shape = _record(record["shape"], "InvalidTail", {"m", "k", "n", "last_m", "last_k", "last_n", "last_pack_n",
                                                    "padded_m", "padded_n", "y_stride"})
    m, k, n = (_uint(shape[key], 32, positive=True, reason="UnsupportedShape") for key in ("m", "k", "n"))
    ref = _record(record["method6"], "ReferenceRoute", _M6.keys() | _RESULT | {"m", "k", "n"})
    _expect(ref, {"op_id": op, "m": m, "k": k, "n": n}, "ReferenceBinding")
    _require(k in (2048, 7680), "UnsupportedShape")
    widths = [min(2048, k - k0) for k0 in range(0, k, 2048)]
    _expect(shape, {"last_m": (m - 1) % 32 + 1, "last_k": widths[-1], "last_n": (n - 1) % 32 + 1,
                    "last_pack_n": (n - 1) % 64 + 1}, "InvalidTail")
    _expect(shape, {"y_stride": 4 * m}, "InvalidStride")
    _expect(shape, {"padded_m": (m + 31) & -32, "padded_n": (n + 63) & -64}, "InvalidPadding")
    candidate = _record(record["candidate"], "MissingCapture")
    _expect(candidate, _ROUTE, "RouteMismatch")
    _expect(candidate, {"op_id": op}, "BindingMismatch")
    _expect(candidate, {"validation": "device_sticky"}, "MissingFiniteValidation")
    first = _replay(record, op, m, n, widths)
    tiles = record["tap"]["tiles"]
    _memory(candidate, tiles, m)
    _require("sticky" in candidate, "MissingSticky")
    _require(_identical(candidate["sticky"], first), "StickyMismatch")
    ok = first is None
    words = n * m if ok else 0
    status = {"status": 0 if ok else 4, "tag": "HMI1" if ok else None}
    _expect(ref, {**_M6, **status}, "ReferenceRoute")
    _expect(ref, {"checked": words}, "ReferenceCoverage")
    _require(len(_array(ref["output"], "ReferenceCoverage")) == words, "ReferenceCoverage")
    _expect(candidate, {**status, "finite": ok}, "FailureStatus")
    coverage = "OutputCoverage" if ok else "PartialSuccess"
    _expect(candidate, {"checked": words, "published_bytes": 4 * words, "cached_bytes": 0}, coverage)
    _require(len(_array(candidate.get("output"), coverage)) == words, coverage)
    _record(candidate, "RouteMismatch", _CANDIDATE)
    if ok:
        _output(ref["output"], tiles, op, m, n, "ReferenceMismatch")
        _output(candidate["output"], tiles, op, m, n, "ProjectionMismatch")
    return dict(kind="synthetic", promoted=False, status="ok" if ok else "NonFinite", tiles=len(tiles),
                group_widths=widths, compared_words=words, published_bytes=4 * words, first_failure=first,
                first_divergence=None, max_abs_error=0 if ok else None)


# These H5.1 observations are provenance, not phases in either current timeline.
_HISTORICAL = {"source": "H5.1", "body_projections": 153, "dsp_epilogue_us": 199204, "host_finite_ns": 45477000}
_UNOBSERVED = dict.fromkeys(("busy_cycles", "utilization_pct", "physical_dram_bytes", "driver_dma_bytes",
                            "vtcm_scratch_peak_bytes"))
_HOST = ("copy_x", "publish", "rpc_wait", "acquire", "finite_check", "copy_y")
_SLAB = (("w_stage", "w_stage_us"), ("stage_sync", "hmx_sync_us"), ("hmx_issue", "hmx_issue_us"),
         ("drain_sync", "hmx_sync_us"), ("epilogue", "epilogue_us"))
_NESTED = ("hvx", "finite", "tail")
_OUTER_US = ("x_pack_us", "w_stage_us", "hmx_issue_us", "hmx_sync_us", "epilogue_us")
_TIMES = (*_OUTER_US, "hvx_us", "finite_us", "tail_us")


def _span(value, bits, reason, *, empty=False):
    _require(len(_array(value, reason)) == 2, reason)
    start, end = (_uint(t, bits) for t in value)
    _require(start == end if empty else start < end, reason)
    return start, end


def _host(host, turn, words, validate):
    _record(host, "HostCoverage")
    _require("finite_check" in host and (host["finite_check"] is not None) == validate, "MissingFiniteValidation")
    _expect(host, {"checked": words if validate else 0}, "FiniteCoverage")
    _record(host, "HostCoverage", {"window", "checked", *_HOST})
    low, high = _span(host["window"], 64, "HostBounds")
    cursor = low
    times = {}
    for key in _HOST:
        if key == "finite_check" and not validate:
            times[key] = 0
            continue
        start, end = _span(host[key], 64, "MissingFiniteValidation" if key == "finite_check" else "HostBounds")
        _require(low <= start and end <= high, "HostBounds")
        _require(start >= cursor, "HostOverlap")
        if key == "rpc_wait":
            _require((start, end) == (turn["submit_ns"], turn["returned_ns"]), "ProfileBinding")
        times[key] = end - start
        cursor = end
    wall, covered = high - low, sum(times.values())
    _require(20 * covered >= 19 * wall, "HostCoverage")
    return dict(host_wall_ns=wall, host_covered_ns=covered, host_copy_ns=times["copy_x"] + times["copy_y"],
                host_finite_ns=times["finite_check"])


def _profile(profile, op, cursor, low, high):
    _record(profile, "ProfileCoverage")
    _expect(profile, {"op_id": op["op_id"], "dispatch": op["dispatch"]}, "ProfileBinding")
    _expect(profile, {"device": "cdsp", "epilogue": _VARIANT}, "RouteMismatch")
    _expect(profile, {"checked": op["checked"]}, "FiniteCoverage")
    _require("sticky" in profile, "MissingSticky")
    _require(profile["sticky"] is None, "StickyMismatch")
    _record(profile, "ProfileCoverage", {"op_id", "dispatch", "epilogue", "device", "checked", "sticky",
                                         "x_pack", "slabs", "counters"})
    packs, slabs = op["x_packs"], (op["m"] + 31) // 32
    _require(len(_array(profile["slabs"], "ProfileCoverage")) == slabs, "ProfileCoverage")
    times = dict.fromkeys(_TIMES, 0)

    def region(value, counter):
        nonlocal cursor
        start, end = _span(value, 32, "ProfileCoverage")
        _require(low <= start and end <= high, "DspBounds")
        _require(start >= cursor, "DspOverlap")
        times[counter] += end - start
        cursor = end
        return start

    region(profile["x_pack"], "x_pack_us")
    for slab in profile["slabs"]:
        _record(slab, "ProfileCoverage")
        _require("finite" in slab, "MissingFiniteValidation")
        _record(slab, "ProfileCoverage", {name for name, _ in _SLAB} | set(_NESTED))
        for name, counter in _SLAB:
            begin = region(slab[name], counter)
        # The last region is finish. Its children must partition it exactly;
        # they are never added to locked wall coverage a second time.
        for name in _NESTED:
            reason = "MissingFiniteValidation" if name == "finite" else "ProfileCoverage"
            start, end = _span(slab[name], 32, reason, empty=name == "tail" and op["n"] % 64 == 0)
            _require(start >= begin and end <= cursor, "DspOverlap")
            _require(start == begin, "ProfileCoverage")
            times[name + "_us"] += end - start
            begin = end
        _require(begin == cursor, "ProfileCoverage")
    counters = _record(profile["counters"], "ProfileCounter")
    _expect(counters, {"dma_calls": 0, "dma_bytes": 0}, "RouteMismatch")
    expected = dict(times, x_pack_calls=packs, w_stage_calls=slabs, hmx_kernel_calls=packs * slabs,
                    epilogue_calls=packs * slabs, sync_calls=2 * slabs, dma_calls=0, dma_bytes=0)
    _require(_identical(counters, expected), "ProfileCounter")
    return times, cursor


def _dsp(profiles, turn):
    ops = turn["ops"]
    _require(len(_array(profiles, "ProfileCoverage")) == len(ops), "ProfileCoverage")
    resources = turn["resources"]
    _uint(resources["idle_us"], 32)
    _uint(turn["completion"]["elapsed_ticks"], 32)
    steps = resources["steps"]
    low, high = steps["hmx_lock"]["at_us"], steps["execute"]["at_us"]
    cursor = low
    totals = dict.fromkeys(_TIMES, 0)
    for profile, op in zip(profiles, ops):
        times, cursor = _profile(profile, op, cursor, low, high)
        for key in totals:
            totals[key] += times[key]
    locked, covered = high - low, sum(totals[key] for key in _OUTER_US)
    _require(20 * covered >= 19 * locked, "DspCoverage")
    return dict(totals, locked_us=locked, dsp_covered_us=covered)


def validate_executor_evidence(record):
    """Bind the forced D variant to one validated synchronous C pair and its native clock windows."""
    _envelope(record, "h5.2d.executor.v1")
    _expect(record, {"source": "offline_fixture", "board_traffic": None}, "SyntheticBoardClaim")
    _expect(record, {"debug_taps": False}, "TimedCapture")
    _expect(record, {"decision_metric": "fenced_wall"}, "HardwareActivity")
    _require(_identical(record.get("historical"), _HISTORICAL), "HistoricalMismatch")
    _require(_identical(record.get("unobserved"), _UNOBSERVED), "UnobservableClaim")
    variant = _record(record.get("variant"), "RouteMismatch",
                      {"requested", "selected", "reported", "fallback", *_PRECISION})
    _expect(variant, {"requested": _VARIANT, "selected": _VARIANT, "reported": _VARIANT, "fallback": None},
            "ForcedFallback")
    _expect(variant, _PRECISION, "RouteMismatch")
    policy = record.get("validation")
    _require(policy in ("device_sticky_and_host", "device_sticky"), "MissingFiniteValidation")
    executor = _record(record.get("executor"), "MissingExecutorTrace")
    summary = validate_executor_trace(executor)
    _require(len(executor["turns"]) == 1, "ProfileCoverage")
    turn = executor["turns"][0]
    host = _host(record.get("host"), turn, summary["compared_words"], policy == "device_sticky_and_host")
    dsp = _dsp(record.get("profiles"), turn)
    _record(record, "EvidenceMismatch", _COMMON | {"source", "board_traffic", "decision_metric", "debug_taps",
                                                    "variant", "validation", "historical", "unobserved", "host",
                                                    "executor", "profiles"})
    return dict(kind="synthetic", promoted=False, board_traffic=None, decision_metric="fenced_wall",
                logical_ops=summary["logical_ops"], compared_words=summary["compared_words"],
                **host, **dsp, **_UNOBSERVED)

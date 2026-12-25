"""Offline H5.2 evidence checks. No device access, packet creation or voting."""

from collections import Counter, defaultdict
from fractions import Fraction
from graphlib import CycleError, TopologicalSorter
from hashlib import sha256


__all__ = ["validate_profile", "validate_trace", "validate_review"]


def _require(condition, reason, detail=None):
    if not condition:
        raise ValueError(reason if detail is None else f"{reason}: {detail}")


def _record(value, reason, keys=None):
    _require(isinstance(value, dict) and (keys is None or value.keys() == keys), reason)
    return value


def _array(value, reason):
    _require(isinstance(value, list), reason)
    return value


def _text(value, reason):
    _require(isinstance(value, str) and value.strip(), reason)
    return value


def _names(values, reason):
    names = {_text(name, reason) for name in _array(values, reason)}
    _require(names and len(names) == len(values), reason)
    return names


def _uint(value, bits=64, *, positive=False, reason="CounterRange"):
    # In particular, JSON booleans and integral-looking floats aren't wire integers.
    _require(type(value) is int and (1 if positive else 0) <= value < 1 << bits, reason)
    return value


def _checked(total):
    # All summands and factors are nonnegative; Python retains the full result.
    _require(total < 1 << 64, "CounterOverflow")
    return total


def _packed_bytes(m, k):
    # Method 6/14 W8: one 1024-byte tile per K32, then two 32-word
    # metadata vectors per K2048 group, including the final partial M32 slab.
    return _checked(((m + 31) // 32) * (((k + 31) // 32) * 1024 + ((k + 2047) // 2048) * 256))


# H5.1 schema 1, Q8_0 text prefill. The inventory is independent of the capture.
_MODEL = "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4"
_BODY = {
    (7680, 2048): 48, (2048, 7680): 24, (2048, 2048): 35,
    (6144, 2048): 13, (512, 2048): 22, (16, 2048): 11,
}
_PROFILE = {"schema_version", "total_ns", "stages", "conversions", "events"}
_EVIDENCE = {
    "model_sha256", "route", "host_time_unit", "dsp_time_unit", "median_ns",
    "attribution_denominator_ns",
}
_STAGES = {
    "embedding", "layer_norm", "short_conv", "attention_core", "swiglu",
    "add", "output_norm", "schedule", "batch_bind", "other",
}
_EVENT = {"seq", "m", "k", "n", "path", "dtype", "wall_ns"}
_HMX_EVENT = _EVENT | {"hmx"}
_HOST_TIMES = (
    "weight_copy_ns", "input_copy_ns", "rpc_wait_ns", "output_copy_ns",
    "finite_check_ns", "prepare_ns",
)
_HOST_TOTALS = _HOST_TIMES + ("rpc_calls", "prepare_calls", "host_copy_ops", "host_copy_bytes")
_HOST = {*_HOST_TOTALS, "dsp"}
_DSP_TIMES = ("x_pack_us", "w_stage_us", "hmx_issue_us", "hmx_sync_us", "epilogue_us")
_DSP_TOTALS = _DSP_TIMES + (
    "locked_total_us", "hmx_active_us", "hmx_idle_us", "sync_calls", "x_pack_calls",
    "w_stage_calls", "hmx_kernel_calls", "epilogue_calls", "panels", "slabs", "tiles",
    "x_ddr_bytes", "w_ddr_bytes", "y_ddr_bytes", "x_vtcm_bytes", "w_vtcm_bytes",
    "y_vtcm_bytes", "dma_calls", "dma_bytes",
)
_POWER = (
    "power_get_rc", "clk_freq_hz", "dcvs_enabled", "max_mips", "max_bus_bw_lo",
    "max_bus_bw_hi", "hmx_v2_rc", "hmx_v1_rc", "dcvs_rc", "requested_hmx_corner",
    "requested_perf_mode", "requested_freq_mhz",
)
_DSP_WORDS = ("profile_version",) + _DSP_TOTALS + _POWER
_DSP = {*_DSP_WORDS, "reserved"}


def _profile_evidence(evidence, total):
    _record(evidence, "MissingTelemetry", _EVIDENCE)
    _require(evidence["model_sha256"] == _MODEL, "ModelMismatch")
    _require(evidence["route"] == "hmx-q8-method14", "RouteMismatch")
    _require(evidence["host_time_unit"] == "ns" and evidence["dsp_time_unit"] == "us", "TimeUnitMismatch")
    _require(_uint(evidence["attribution_denominator_ns"]) == total, "DenominatorMismatch")
    return _uint(evidence["median_ns"], positive=True)


def _conversions(records, weight_bytes):
    _array(records, "ConversionRecord")
    _require(bool(records) == bool(weight_bytes) and len(records) <= 16, "ConversionRecord")
    repeated = 0
    for index, record in enumerate(records):
        _record(record, "ConversionRecord", {"ns", "bytes", "repeated"})
        _uint(record["ns"], positive=True)
        _require(_uint(record["bytes"], positive=True) == weight_bytes, "ConversionRecord")
        _require(record["repeated"] is (index != 0), "ConversionRecord")
        repeated += record["repeated"]
    return {"count": len(records), "repeated_count": repeated, "records": records}


def _record_hmx(event, host, dsp, power, copies):
    seq = event["seq"]
    detail = _record(event["hmx"], "MissingTelemetry", _HOST)
    stats = _record(detail["dsp"], "MissingTelemetry", _DSP)
    for key in _HOST_TOTALS:
        host[key] = _checked(host[key] + _uint(detail[key]))
    for key in _DSP_WORDS:
        _uint(stats[key], 32)
    reserved = _array(stats["reserved"], "MissingTelemetry")
    _require(len(reserved) == 2 and all(_uint(word, 32) == 0 for word in reserved), "MissingTelemetry", seq)
    _require(stats["profile_version"] == 1, "ProfileVersion", seq)
    _require(stats["power_get_rc"] == 0 and stats["clk_freq_hz"] and stats["dcvs_enabled"] <= 1,
             "MissingTelemetry", seq)

    # Schema 1 retains only the last DSP reply, so a second RPC cannot be attributed.
    _require(detail["rpc_calls"] == 1 and detail["host_copy_ops"] == 3, "CopyCountMismatch", seq)
    _require(detail["prepare_calls"] <= 1 and (detail["prepare_calls"] or not detail["prepare_ns"]),
             "HostScope", seq)
    _require(_checked(sum(detail[key] for key in _HOST_TIMES)) <= event["wall_ns"], "HostScope", seq)
    locked = stats["locked_total_us"]
    active = stats["hmx_active_us"]
    # Issue-to-drain is a software interval overlapping issue and some, not all, syncs.
    _require(0 < locked * 1000 <= detail["rpc_wait_ns"] and stats["hmx_idle_us"] + active == locked
             and stats["hmx_issue_us"] <= active and sum(stats[key] for key in _DSP_TIMES) <= locked,
             "DspScope", seq)

    m, k, n = event["m"], event["k"], event["n"]
    slabs, kt, groups, packs = (m + 31) // 32, (k + 31) // 32, (k + 2047) // 2048, (n + 63) // 64
    panels = stats["panels"]
    _require(1 <= panels <= packs and stats["slabs"] == slabs
             and stats["tiles"] == slabs * kt * ((n + 31) // 32)
             and stats["x_pack_calls"] == packs and stats["w_stage_calls"] == panels * slabs
             and stats["epilogue_calls"] == packs * slabs and stats["hmx_kernel_calls"] == packs * slabs * groups
             and 2 * panels * slabs <= stats["sync_calls"] <= (panels + packs) * slabs
             and stats["dma_calls"] == stats["dma_bytes"] == 0, "CopyCountMismatch", seq)
    # W is copied once by the host but staged once per resident X panel. The
    # historical schema-1 VTCM Y counter recorded live Y, not all group readouts.
    w, x, y = _packed_bytes(m, k), 4 * k * n, 4 * m * n
    _require(detail["host_copy_bytes"] == w + x + y and stats["w_ddr_bytes"] == w * panels
             and stats["x_ddr_bytes"] == x and stats["y_ddr_bytes"] == y
             and stats["w_vtcm_bytes"] == w * panels and stats["y_vtcm_bytes"] in (y, y * groups)
             and stats["x_vtcm_bytes"] == packs * (kt * 2048 + groups * 256), "CopyBytesMismatch", seq)
    for kind, size in (("weight", w), ("input", x), ("output", y)):
        key = kind + "_bytes"
        copies[key] = _checked(copies[key] + size)
    for key in _DSP_TOTALS:
        dsp[key] = _checked(dsp[key] + stats[key])
    for key in _POWER:
        power[key][stats[key]] += 1


def validate_profile(profile, *, vocab_size=128000, min_coverage=0.95):
    """Account for the 256-token control or its N=16 tiled CPU comparator."""
    _uint(vocab_size, positive=True)
    _require(type(min_coverage) in (int, float) and 0 <= min_coverage <= 1, "CounterRange", "min_coverage")
    _record(profile, "ProfileVersion")
    _require(_uint(profile.get("schema_version"), reason="ProfileVersion") == 1, "ProfileVersion")
    _require(profile.keys() in (_PROFILE, _PROFILE | {"evidence"}), "MissingTelemetry")
    total = _uint(profile["total_ns"], positive=True)
    median = _profile_evidence(profile["evidence"], total) if "evidence" in profile else None
    stages = _record(profile["stages"], "MissingTelemetry", _STAGES)
    stage_sum = _checked(sum(_uint(ns) for ns in stages.values()))
    events = _array(profile["events"], "MissingTelemetry")
    heads = sum(_record(event, "MissingTelemetry").get("m") == vocab_size for event in events)
    _require(heads == 1, "HeadCount", heads)
    route = "hmx" if median is not None or any(e.get("path") == "hmx" for e in events) else "cpu"
    tile_n = 256 if route == "hmx" else 16
    paths, path_wall, counts, wall, dtypes = Counter(), Counter(), Counter(), Counter(), Counter()
    host, dsp, copies = Counter(), Counter(), Counter()
    power = defaultdict(Counter)
    macs = hmx_macs = 0
    for seq, event in enumerate(events):
        final = seq == len(events) - 1
        path = event.get("path")
        _require(path == ("cpu" if final else route), "RouteMismatch", seq)
        _record(event, "MissingTelemetry", _HMX_EVENT if path == "hmx" else _EVENT)
        _require(_uint(event["seq"]) == seq, "SequenceMismatch", seq)
        _require(event["dtype"] == "Q8_0", "ModelMismatch", seq)
        ns = _uint(event["wall_ns"], positive=True)
        m, k, n = (_uint(event[key], positive=True) for key in ("m", "k", "n"))
        if final:
            _require((m, k, n) == (vocab_size, 2048, 1), "HeadShape", seq)
        else:
            _require(m < vocab_size, "ExtraLogits", seq)
            _require((m, k) in _BODY and n == tile_n, "ShapeMismatch", seq)
        work = _checked(m * k * n)
        macs = _checked(macs + work)
        if path == "hmx":
            _record_hmx(event, host, dsp, power, copies)
            hmx_macs = _checked(hmx_macs + work)
        shape = (m, k, n, path)
        counts[shape] += 1
        wall[shape] = _checked(wall[shape] + ns)
        paths[path] += 1
        path_wall[path] = _checked(path_wall[path] + ns)
        dtypes[event["dtype"]] += 1
    for (m, k), expected in _BODY.items():
        _require(counts[m, k, tile_n, route] == expected * (256 // tile_n), "InventoryMismatch", f"{m}x{k}")

    conversions = _conversions(profile["conversions"], copies["weight_bytes"])
    # Conversion precedes capture. Host details, RPC and DSP are nested in
    # projection wall, and the run median is never an attribution denominator.
    projection_sum = _checked(sum(path_wall.values()))
    covered = _checked(stage_sum + projection_sum)
    _require(covered <= total, "OverCoverage")
    floor = Fraction(str(min_coverage))
    _require(covered * floor.denominator >= total * floor.numerator, "UnderCoverage")
    coverage = covered / total
    hmx = {"count": paths["hmx"], "wall_ns": path_wall["hmx"], "logical_macs": hmx_macs}
    if hmx["count"]:
        copies.update(weight_ns=host["weight_copy_ns"], input_ns=host["input_copy_ns"],
                      output_ns=host["output_copy_ns"], finite_check_ns=host["finite_check_ns"])
        hmx.update(
            profile_version=1, host=dict(host), dsp=dict(dsp), host_copy_by_kind=dict(copies),
            rpc_outside_dsp_ns=host["rpc_wait_ns"] - _checked(dsp["locked_total_us"] * 1000),
            driver_dma=None, power_values=dict(power),
            power_common={key: next(iter(hist)) for key, hist in power.items() if len(hist) == 1},
        )
    shapes = [
        {"m": m, "k": k, "n": n, "path": path, "count": counts[m, k, n, path], "wall_ns": ns}
        for (m, k, n, path), ns in sorted(wall.items(), key=lambda row: (-row[1], row[0]))
    ]
    ordered_stages = sorted(stages.items(), key=lambda row: -row[1])
    rate = round(256_000_000_000 / total, 3)
    report = {
        "profile": None, "total_ns": total, "total_ms": round(total / 1e6, 3),
        "tokens": 256, "tokens_per_s": rate, "tokens_per_s_256": rate,
        "stages_ms": {key: round(ns / 1e6, 3) for key, ns in ordered_stages},
        "stages_pct": {key: round(ns / total * 100, 3) for key, ns in ordered_stages},
        "stage_sum_ns": stage_sum, "projection_sum_ns": projection_sum,
        "covered_ns": covered, "unaccounted_ns": total - covered,
        "coverage": coverage, "coverage_pct": round(coverage * 100, 4),
        "event_count": len(events), "path_counts": dict(paths), "path_wall_ns": dict(path_wall),
        "dtype_counts": dict(dtypes), "shapes": shapes, "logical_macs": macs, "hmx": hmx,
        "logits": {
            "vocab_size": vocab_size, "projection_count": heads,
            "head": {key: events[-1][key] for key in ("seq", "m", "k", "n", "path", "wall_ns")},
            "other_events_with_vocab_or_larger_m": 0,
        },
        "conversions": conversions, "repeated_conversion": conversions["repeated_count"] != 0,
    }
    if median is not None:
        report["median_tokens_per_s_256"] = round(256_000_000_000 / median, 3)
    return report


# Graph trace v1. The plan inventory and memory declarations are not derived
# from the observed event count or the physical dispatch counters.
_CLOCKS = {"HAP_perf_get_time_us": ("us", 32, 1000), "CLOCK_MONOTONIC": ("ns", 64, 1)}


def _acyclic(dependencies, reason):
    try:
        TopologicalSorter(dependencies).prepare()
    except CycleError:
        raise ValueError(reason) from None


def _phase_times(clock, phases):
    source = _text(_record(clock, "ClockSource").get("source"), "ClockSource")
    _require(source in _CLOCKS, "ClockSource")
    unit, bits, scale = _CLOCKS[source]
    _require(clock.get("unit") == unit, "TimeUnitMismatch")
    _require(_uint(clock.get("bits"), reason="ClockSource") == bits, "ClockSource")
    modulus = 1 << bits
    spans, parents, durations = {}, {}, {}
    roots = []
    for phase in _array(phases, "PhaseNesting"):
        _record(phase, "PhaseNesting")
        name = _text(phase.get("id"), "PhaseNesting")
        _require(name not in spans and "parent" in phase, "PhaseNesting")
        parent = phase["parent"]
        if parent is None:
            roots.append(name)
        else:
            parents[name] = _text(parent, "PhaseNesting")
        start = _uint(phase.get("start"), bits)
        end = _uint(phase.get("end"), bits)
        wraps = _uint(phase.get("wraps"), reason="TimerWrap")
        ticks = end - start + wraps * modulus
        _require(ticks >= 0, "TimerWrap", name)
        durations[name] = _checked(ticks * scale)
        spans[name] = (start, ticks)
    _require(len(roots) == 1, "PhaseNesting")
    _acyclic({child: [parent] for child, parent in parents.items()}, "PhaseNesting")
    children = defaultdict(list)
    for child, parent in parents.items():
        _require(parent in spans, "PhaseNesting", child)
        start, ticks = spans[child]
        base, length = spans[parent]
        # Express both endpoints relative to the parent, including across zero.
        offset = (start - base) % modulus
        limit = _checked(offset + ticks)
        _require(limit <= length, "PhaseNesting", child)
        children[parent].append((offset, limit))
    for siblings in children.values():
        previous = 0
        for start, end in sorted(siblings):
            _require(start >= previous, "PhaseNesting")
            previous = end
    return durations[roots[0]], durations


def _dispatches(trace, phases):
    chunks = {}
    end = None
    for chunk in _array(trace.get("chunks"), "ChunkMismatch"):
        _record(chunk, "ChunkMismatch")
        key = _uint(chunk.get("id"), reason="ChunkMismatch")
        start = _uint(chunk.get("start"), reason="ChunkMismatch")
        _require(key not in chunks and (end is None or start == end), "ChunkMismatch")
        chunks[key] = _uint(chunk.get("tokens"), positive=True, reason="ChunkMismatch")
        end = _checked(start + chunks[key])
    dispatches = {}
    for dispatch in _array(trace.get("dispatches"), "MissingDispatch"):
        _record(dispatch, "MissingDispatch")
        name = _text(dispatch.get("id"), "MissingDispatch")
        _require(name not in dispatches, "MissingDispatch", name)
        _require(_uint(dispatch.get("chunk"), reason="ChunkMismatch") in chunks, "ChunkMismatch", name)
        _require(_text(dispatch.get("phase"), "PhaseNesting") in phases, "PhaseNesting", name)
        _text(dispatch.get("device"), "MissingDevice")
        _text(dispatch.get("implementation"), "MissingImplementation")
        _require(dispatch.get("status") == "ok", "DispatchStatus", name)
        dispatches[name] = dispatch
    _require(dispatches, "MissingDispatch")
    _require({d["chunk"] for d in dispatches.values()} == chunks.keys(), "ChunkMismatch")
    return chunks, dispatches


def _logical_ops(events, required_ops, dispatches, inputs):
    required = _names(required_ops, "LogicalCoverage")
    _require(required.isdisjoint(inputs), "IllegalAlias")
    ops = {}
    for seq, event in enumerate(events):
        _record(event, "LogicalCoverage")
        _require(_uint(event.get("seq"), reason="SequenceMismatch") == seq, "SequenceMismatch", seq)
        op = _text(event.get("op"), "LogicalCoverage")
        _require(op in required and op not in ops, "LogicalCoverage", op)
        name = _text(event.get("dispatch"), "MissingDispatch")
        _require(name in dispatches, "MissingDispatch", op)
        _require(_uint(event.get("chunk"), reason="ChunkMismatch") == dispatches[name]["chunk"], "ChunkMismatch", op)
        _require(event.get("status") == "ok", "OpStatus", op)
        reads = _names(event.get("reads"), "UndefinedRead")
        _require(all(source in required or source in inputs for source in reads), "UndefinedRead", op)
        ops[op] = event
    _require(ops.keys() == required, "LogicalCoverage")
    _acyclic({op: event["reads"] for op, event in ops.items()}, "DependencyCycle")
    return ops


def _trace_views(trace, inputs, ops):
    arenas = _record(trace.get("arenas"), "ArenaBounds")
    high = {}
    for name, arena in arenas.items():
        _text(name, "ArenaBounds")
        _record(arena, "ArenaBounds", {"capacity", "writable"})
        _uint(arena["capacity"], positive=True)
        _require(type(arena["writable"]) is bool, "ArenaBounds")
        high[name] = 0
    ranges = defaultdict(list)
    views = {}

    def register(name, view, output):
        reason = "OutputSlice" if output else "ArenaBounds"
        _text(name, reason)
        keys = {"arena", "offset", "bytes"}
        if not output:
            keys.add("kind")
        _record(view, reason, keys)
        domain = _text(view["arena"], "ArenaBounds")
        _require(domain in arenas, "ArenaBounds", name)
        arena = arenas[domain]
        offset = _uint(view["offset"])
        end = _checked(offset + _uint(view["bytes"], positive=True))
        _require(end <= arena["capacity"], "ArenaBounds", name)
        if output:
            _require(arena["writable"], "IllegalAlias", name)
        else:
            _require(view["kind"] in ("activation", "weight"), "UndefinedRead", name)
            _require(view["kind"] != "weight" or not arena["writable"], "MutableWeights", name)
        high[domain] = max(high[domain], end)
        ranges[domain].append((offset, end, output))
        views[name] = view

    for name, view in inputs.items():
        register(name, view, False)
    for name, event in ops.items():
        register(name, event.get("output"), True)
    # All v1 results remain live until completion. Reusing an input is a read
    # of the same view ID, not another allocation at an overlapping address.
    for spans in ranges.values():
        previous, was_output = 0, False
        for start, end, output in sorted(spans):
            _require(start >= previous, "LiveOutputOverlap" if output and was_output else "IllegalAlias")
            previous, was_output = end, output
    claimed = _record(trace.get("high_water_bytes"), "HighWaterMismatch")
    _require(claimed.keys() == high.keys() and all(_uint(claimed[k]) == v for k, v in high.items()),
             "HighWaterMismatch")
    return views, high


def _shape(value):
    _require(isinstance(value, list) and len(value) == 3, "ShapeMismatch")
    for dim in value:
        _uint(dim, positive=True, reason="ShapeMismatch")
    return value


def _trace_work(ops, views, chunks, dispatches):
    logical = padded = 0
    reads, writes = defaultdict(set), defaultdict(Counter)
    for op, event in ops.items():
        name = event["dispatch"]
        m, k, n = _shape(event.get("shape"))
        pm, pk, pn = _shape(event.get("padded_shape"))
        _require(n == chunks[event["chunk"]] and pm >= m and pk >= k and pn >= n, "ShapeMismatch", op)
        logical = _checked(logical + m * k * n)
        padded = _checked(padded + pm * pk * pn)
        output = views[op]
        _require(output["bytes"] == _checked(4 * m * n), "OutputSlice", op)
        writes[name][output["arena"]] += output["bytes"]
        w8 = dispatches[name]["implementation"].startswith("hmx.w8")
        if w8:
            _require(pm % 32 == pk % 32 == pn % 32 == 0, "ShapeMismatch", op)
        weights = 0
        for source in event["reads"]:
            view = views[source]
            if source in ops:
                _require(ops[source]["seq"] < event["seq"], "UndefinedRead", source)
            if w8:
                weight = view.get("kind") == "weight"
                weights += weight
                size = _packed_bytes(pm, pk) if weight else _checked(4 * k * n)
                _require(view["bytes"] == size, "ShapeMismatch", source)
            # A fused producer's intermediate is not an external dispatch input.
            if source not in ops or ops[source]["dispatch"] != name:
                reads[name].add(source)
        if w8:
            _require(weights == 1 and len(event["reads"]) == 2, "ShapeMismatch", op)

    inputs, outputs = Counter(), Counter()
    total_bytes = 0
    for name, dispatch in dispatches.items():
        _require(name in writes, "MissingDispatch", name)
        incoming = Counter()
        for source in reads[name]:
            view = views[source]
            incoming[view["arena"]] += view["bytes"]
        for key, expected, totals in (("input_bytes", incoming, inputs), ("output_bytes", writes[name], outputs)):
            claimed = _record(dispatch.get(key), "TrafficMismatch")
            for size in claimed.values():
                total_bytes = _checked(total_bytes + _uint(size))
            _require(claimed == expected, "TrafficMismatch", name)
            totals.update(expected)
    return logical, padded, dict(inputs), dict(outputs)


def validate_trace(trace):
    """Validate complete logical coverage independently of fusion and timed scopes."""
    _record(trace, "TraceVersion")
    _require(_uint(trace.get("trace_version"), reason="TraceVersion") == 1, "TraceVersion")
    _require(_uint(trace.get("dropped_events"), reason="DroppedEvents") == 0, "DroppedEvents")
    events = _array(trace.get("events"), "TruncatedTrace")
    _require(trace.get("truncated") is False and _uint(trace.get("event_count"), reason="TruncatedTrace") == len(events),
             "TruncatedTrace")
    elapsed, phases = _phase_times(trace.get("clock"), trace.get("phases"))
    chunks, dispatches = _dispatches(trace, phases)
    inputs = _record(trace.get("inputs"), "UndefinedRead")
    ops = _logical_ops(events, trace.get("required_ops"), dispatches, inputs)
    views, high = _trace_views(trace, inputs, ops)
    logical, padded, incoming, outgoing = _trace_work(ops, views, chunks, dispatches)
    return {
        "logical_ops": len(ops), "physical_dispatches": len(dispatches),
        "logical_macs": logical, "padded_macs": padded,
        "input_bytes": incoming, "output_bytes": outgoing, "high_water_bytes": high,
        "elapsed_ns": elapsed, "phase_ns": phases,
    }


# Review authority is an out-of-band orchestrator input, never a property of
# the packet, the submitted votes or a previous result from this module.
_REVIEWERS = ("deepseek-1214", "kimi-k3.1")
_PREDECESSORS = {
    "A0": (), "A": ("A0",), "B": ("A",), "C0": ("A0",), "C": ("B", "C0"),
    "D": ("C",), "E": ("C",), "F": ("C",), "G": ("C",), "H": ("C",),
    "I": ("F", "G", "H"), "J": ("I",),
}
_BINDING = {"gate", "variant", "round", "revision", "packet_sha256"}
_RESPONSE = _BINDING | {"verdict", "checked", "rerun", "counterexample", "blockers", "required_changes"}


def _by_reviewer(records):
    pair = {}
    for item in _array(records, "MissingVote"):
        reviewer = _record(item, "UnverifiedInvocation").get("reviewer")
        _require(reviewer in _REVIEWERS, "UnauthorizedReviewer")
        _require(reviewer not in pair, "DuplicateReviewer", reviewer)
        pair[reviewer] = item
    _require(len(pair) == 2, "MissingVote")
    return pair


def _verify_response(context, response):
    for key, reason in (("gate", "GateMismatch"), ("variant", "VariantMismatch"), ("revision", "RevisionMismatch")):
        _require(_text(context.get(key), reason) == response.get(key), reason)
    _require(_uint(context.get("round"), 32, positive=True, reason="RoundMismatch") ==
             _uint(response.get("round"), 32, positive=True, reason="RoundMismatch"), "RoundMismatch")
    _require(response.get("packet_sha256") == context["packet_sha256"], "PacketDigestMismatch")
    _require(response.get("verdict") != "BLOCKED", "BlockedVerdict")
    _require(response.get("verdict") == "PASS", "RejectedVerdict")
    _require(response.keys() == _RESPONSE, "MissingEvidence")
    _require(response["blockers"] == [] and response["required_changes"] == [], "QualifiedPass")
    for key in ("checked", "rerun"):
        entries = _array(response[key], "MissingEvidence")
        _require(entries, "MissingEvidence", key)
        for entry in entries:
            _text(entry, "MissingEvidence")
    _text(response["counterexample"], "MissingEvidence")


def _verify_tests(context):
    required = _names(context.get("mandatory_tests"), "MissingTest")
    passed = set()
    for record in _array(context.get("test_records"), "MissingTest"):
        name = _text(_record(record, "MissingTest").get("name"), "MissingTest")
        if name in required:
            status = record.get("status")
            _require(status != "skipped", "SkippedTest", name)
            _require(status == "passed", "FailedTest", name)
            passed.add(name)
    _require(passed == required, "MissingTest")


def _dependencies(records):
    bindings = {}
    for record in _array(records, "StaleDependency"):
        _record(record, "StaleDependency")
        gate = _text(record.get("gate"), "StaleDependency")
        variant = _text(record.get("variant"), "StaleDependency")
        revision = _text(record.get("revision"), "StaleDependency")
        digest = _text(record.get("packet_sha256"), "StaleDependency")
        ids = record.get("receipt_ids")
        _require(gate.endswith(".GREEN") and (gate, variant) not in bindings, "StaleDependency")
        _require(len(digest) == 64 and all(c in "0123456789abcdef" for c in digest), "StaleDependency")
        _require(len(_names(ids, "StaleDependency")) == 2, "StaleDependency")
        bindings[gate, variant] = (revision, digest, tuple(ids))
    return bindings


def _verify_dependencies(context):
    gate = context["gate"]
    parts = gate.removeprefix("H5.2").split(".")
    _require(gate.startswith("H5.2") and parts[0] in _PREDECESSORS and parts[-1] in ("RED", "GREEN"),
             "GateMismatch")
    required = _dependencies(context.get("required_dependencies"))
    current = _dependencies(context.get("current_approvals"))
    # The orchestrator binds the exact variants and any additional route dependencies.
    declared = {name for name, variant in required}
    for predecessor in _PREDECESSORS[parts[0]]:
        _require(f"H5.2{predecessor}.GREEN" in declared, "StaleDependency", predecessor)
    for key, binding in required.items():
        _require(current.get(key) == binding, "StaleDependency", key[0])


def validate_review(context, manifest_bytes, receipts):
    """Return existing authenticated receipt IDs, not an approval or a new vote."""
    _record(context, "UnverifiedInvocation")
    order = _array(context.get("authorized_reviewers"), "UnauthorizedReviewer")
    _require(len(order) == 2 and all(name in order for name in _REVIEWERS), "UnauthorizedReviewer")
    _require(isinstance(manifest_bytes, bytes) and manifest_bytes
             and sha256(manifest_bytes).hexdigest() == context.get("packet_sha256"), "PacketDigestMismatch")
    # Index the entire authoritative log first: a caller cannot select a passing
    # pair out of three responses. Only the routing record supplies identity.
    logged = _by_reviewer(context.get("invocations"))
    submitted = _by_reviewer(receipts)
    runs, ids = set(), []
    for reviewer in order:
        entry = logged[reviewer]
        _require(entry.get("source") == "authenticated_log", "UnverifiedInvocation")
        invocation = _text(entry.get("invocation"), "UnverifiedInvocation")
        receipt_id = _text(entry.get("receipt_id"), "UnverifiedInvocation")
        _require(invocation not in runs and receipt_id not in ids, "UnverifiedInvocation")
        runs.add(invocation)
        ids.append(receipt_id)
        response = _record(entry.get("response"), "UnverifiedInvocation")
        vote = submitted[reviewer]
        _require("invocation" not in response and "reviewer" not in response
                 and vote.get("invocation") == invocation and len(vote) == len(response) + 2
                 and all(key in vote and type(vote[key]) is type(value) and vote[key] == value
                         for key, value in response.items()), "UnverifiedInvocation", reviewer)
        _verify_response(context, response)
    _verify_tests(context)
    _verify_dependencies(context)
    return ids

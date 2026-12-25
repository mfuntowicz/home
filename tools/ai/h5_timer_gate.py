"""Offline H5.2A checks. The runner, not this arithmetic, authenticates captures."""

import re
from collections import Counter
from math import prod


__all__ = ["validate_active", "validate_calibration", "validate_transport", "validate_route", "validate_baseline"]

_HOST = "CLOCK_MONOTONIC"
_DSP = "HAP_perf_get_time_us"
_BODY = {
    (7680, 2048): 48, (2048, 7680): 24, (2048, 2048): 35,
    (6144, 2048): 13, (512, 2048): 22, (16, 2048): 11,
}
_CALLS = sum(_BODY.values())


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


def _same(value, expected):
    # In particular False, 0 and 0.0 are distinct wire values.
    return type(value) is type(expected) and value == expected


def _expect(record, fields, reason):
    for key, value in fields.items():
        _require(key in record and _same(record[key], value), reason, key)


def _uint(value, bits=64, *, positive=False, reason="CounterRange"):
    _require(type(value) is int and (1 if positive else 0) <= value < 1 << bits, reason)
    return value


def _checked(total):
    _require(0 <= total < 1 << 64, "CounterOverflow")
    return total


def _mean(total, count):
    quotient, remainder = divmod(total, count)
    return total / count if remainder else quotient


# The historical estimate is a label, not a rate derived from these spans.
_ACTIVITY = {
    "busy_cycles": None, "utilization_pct": None, "decision_metric": "fenced_wall",
    "estimate_tmac_s": 17.96, "estimate_status": "unverified",
}


def _span(value):
    _require(isinstance(value, list) and len(value) == 2, "ActiveNesting")
    start, end = (_uint(tick, 32) for tick in value)
    _require(start < end, "ActiveNesting")
    return start, end


def validate_active(record):
    """Reconcile a locked software region without counting nested timers twice."""
    _record(record, "ActiveDefinition", {"capture_ns", "projection_ns", "spans_us", "counters_us", "claim"})
    claim = _record(record["claim"], "ActiveDefinition")
    _require(claim.get("definition") == "software_issue_to_drain_including_wait", "ActiveDefinition")
    _require(claim.get("aggregation") == "nested_nonadditive", "ActiveNesting")
    _expect(claim, _ACTIVITY, "HardwareActivity")
    spans = _record(record["spans_us"], "ActiveNesting",
                    {"locked", "staging_sync", "issue_to_drain", "issue", "draining_sync"})
    start, end = _span(spans["locked"])
    stage, staged = _span(spans["staging_sync"])
    batch, drained = _span(spans["issue_to_drain"])
    issue, issued = _span(spans["issue"])
    drain, sync_end = _span(spans["draining_sync"])
    # prefill_drain uses the final clock read of prefill_sync itself.
    _require(start <= stage and staged <= batch <= issue and issued <= drain
             and sync_end == drained <= end, "ActiveNesting")
    locked, active = end - start, drained - batch
    issue_us, sync_us = issued - issue, (staged - stage) + (sync_end - drain)
    expected = {"locked_total": locked, "hmx_active": active, "hmx_idle": locked - active,
                "hmx_issue": issue_us, "hmx_sync": sync_us}
    _expect(_record(record["counters_us"], "ActiveCounter", expected.keys()), expected, "ActiveCounter")

    capture = _uint(record["capture_ns"], positive=True)
    projection = _uint(record["projection_ns"], positive=True)
    _require(locked * 1000 <= projection <= capture, "DenominatorMismatch")
    shares = {"capture_pct": round(active * 100_000 / capture, 3),
              "projection_pct": round(active * 100_000 / projection, 3)}
    for key, value in shares.items():
        _require(type(claim.get(key)) in (int, float) and claim[key] == value, "DenominatorMismatch", key)
    _record(claim, "HardwareActivity", _ACTIVITY.keys() | shares.keys() | {"definition", "aggregation"})
    return {
        "issue_to_drain_us": active, "outside_issue_to_drain_us": locked - active,
        "issue_plus_sync_us": issue_us + sync_us, "issue_sync_minus_proxy_us": issue_us + sync_us - active,
        **shares, **_ACTIVITY,
    }


def _clock(clock, source):
    unit, bits, rate = ("us", 32, 1) if source == _DSP else ("ns", 64, 1000)
    _record(clock, "UncalibratedClock")
    _require(clock.get("source") == source and _same(clock.get("bits"), bits), "ClockSource")
    _require(clock.get("unit") == unit, "TimeUnitMismatch")
    _require(_same(clock.get("ticks_per_us"), rate), "UncalibratedClock")
    _record(clock, "UncalibratedClock", {"source", "unit", "bits", "ticks_per_us"})


def _interval(record, bits, first="start", last="end"):
    _require(first in record and last in record, "RawInterval")
    start, end = _uint(record[first], bits), _uint(record[last], bits)
    wraps = _uint(record.get("wraps"), reason="TimerWrap")
    ticks = end - start + (wraps << bits)
    _require(ticks >= 0, "TimerWrap")
    return start, _checked(ticks)


def _disjoint(spans, bits, reason):
    # Serialized captures may straddle zero. Compare the last unwrapped end
    # with the first start in the next period as well as neighboring spans.
    spans.sort()
    previous = 0
    for start, length in spans:
        _require(previous <= start, reason)
        previous = start + length
    _require(previous <= spans[0][0] + (1 << bits), reason)


def _fence(fence, count, bits, start, earliest, elapsed):
    _record(fence, "CompletionFence", {"status", "through", "tick"})
    _require(fence["status"] == "ok" and _same(fence["through"], count - 1), "CompletionFence")
    offset = (_uint(fence["tick"], bits, reason="CompletionFence") - start) % (1 << bits)
    _require(earliest <= offset <= elapsed, "CompletionFence")


def _batch_proof(window, repeats, start, ticks):
    inputs = _array(window.get("inputs"), "WorkProof")
    _require(len(inputs) == repeats and "checksum" in window, "WorkProof")
    for value in inputs:
        _uint(value, reason="WorkProof")
    checksum = window["checksum"]
    if checksum is None:
        _require(repeats > 1 and all(inputs[i - 1] != inputs[i] for i in range(1, repeats)), "WorkProof")
    else:
        _record(checksum, "WorkProof", {"expected", "observed"})
        _require(_same(checksum["observed"], _uint(checksum["expected"], reason="WorkProof")), "WorkProof")

    completions = _array(window.get("completions"), "CompletionMismatch")
    _require(len(completions) == repeats, "CompletionMismatch")
    seen = set()
    latest = 0
    for completion in completions:
        _record(completion, "CompletionMismatch", {"seq", "tick", "status"})
        seq = _uint(completion["seq"], reason="CompletionMismatch")
        _require(seq < repeats and seq not in seen and completion["status"] == "ok", "CompletionMismatch")
        seen.add(seq)
        offset = (_uint(completion["tick"], 32, reason="CompletionMismatch") - start) % (1 << 32)
        _require(offset <= ticks, "CompletionMismatch")
        latest = max(latest, offset)
    _fence(window.get("fence"), repeats, 32, start, latest, ticks)


_WINDOW = {"source", "repeats", "start", "end", "wraps", "uncertainty_ticks"}
_BATCH_WINDOW = _WINDOW | {"inputs", "checksum", "completions", "fence"}


def _sweep(windows, spans, *, batch=False):
    _require(len(_array(windows, "RepeatSweep")) >= 2, "RepeatSweep")
    counts, durations, errors = [], [], []
    for window in windows:
        _record(window, "RawInterval")
        _require(window.get("source") == _DSP, "ClockDomain")
        count = _uint(window.get("repeats"), positive=True, reason="RepeatSweep")
        _require(not counts or counts[-1] < count, "RepeatSweep")
        start, ticks = _interval(window, 32)
        elapsed_ns = _checked(ticks * 1000)
        _require(ticks >= 1000, "ShortWindow")
        error = _uint(window.get("uncertainty_ticks"), positive=True, reason="Uncertainty")
        _require(error <= ticks, "Uncertainty")
        if batch:
            _batch_proof(window, count, start, ticks)
        _record(window, "RawInterval", _BATCH_WINDOW if batch else _WINDOW)
        spans.append((start, ticks))
        counts.append(count)
        durations.append(elapsed_ns)
        errors.append(error * 1000)
    return counts, durations, errors


def _shape(value):
    _require(isinstance(value, list) and len(value) == 3, "ShapeMismatch")
    return tuple(_uint(dim, 32, positive=True, reason="ShapeMismatch") for dim in value)


def validate_calibration(record):
    """Check every raw warm sweep and count work only in the fenced windows."""
    _record(record, "UncalibratedClock", {"id", "warmups", "clock", "timer_read", "empty_loop", "batches", "claim"})
    _text(record["id"], "UncalibratedClock")
    _uint(record["warmups"], positive=True, reason="UncalibratedClock")
    _clock(record["clock"], _DSP)
    spans = []
    counts, reads, read_errors = _sweep(record["timer_read"], spans)
    loop_counts, loops, loop_errors = _sweep(record["empty_loop"], spans)
    _require(counts == loop_counts, "RepeatSweep")
    read_cost, empty_cost = [], []
    for count, read, loop in zip(counts, reads, loops):
        _require(read > loop, "UncalibratedClock")
        read_cost.append(_mean(read - loop, count))
        empty_cost.append(_mean(loop, count))

    batches = _array(record["batches"], "UncalibratedClock")
    _require(len(batches) >= 2, "UncalibratedClock")
    seen, walls, errors = set(), [], []
    logical = padded = 0
    for batch in batches:
        _record(batch, "ShapeMismatch", {"shape", "padded_shape", "windows"})
        shape, physical = _shape(batch["shape"]), _shape(batch["padded_shape"])
        m, k, n = shape
        _require((m, k) in _BODY and n == 256 and shape not in seen, "ShapeMismatch")
        _require(physical == tuple((dim + 31) // 32 * 32 for dim in shape), "ShapeMismatch")
        seen.add(shape)
        repeats, ns, uncertainty = _sweep(batch["windows"], spans, batch=True)
        count = sum(repeats)
        logical = _checked(logical + count * prod(shape))
        padded = _checked(padded + count * prod(physical))
        walls.extend(ns)
        errors.extend(uncertainty)
    _disjoint(spans, 32, "RawInterval")
    claim = _record(record["claim"], "TimingBasis")
    _require(claim.get("basis") == "fenced_batch_wall", "TimingBasis")
    _require(_same(claim.get("ops_per_mac"), 2), "OperationConvention")
    _require(_same(claim.get("logical_macs"), logical) and _same(claim.get("padded_macs"), padded), "MacMismatch")
    _record(claim, "TimingBasis", {"basis", "logical_macs", "padded_macs", "ops_per_mac"})
    return {
        "timer_read_ns": reads, "empty_loop_ns": loops, "ticks_per_us": record["clock"]["ticks_per_us"],
        "read_cost_ns": read_cost, "empty_cost_ns": empty_cost, "fenced_batch_ns": walls,
        "uncertainty_ns": {"timer_read": read_errors, "empty_loop": loop_errors, "fenced_batch": errors},
        "logical_macs": logical, "padded_macs": padded, "ops_per_mac": 2,
        "useful_ops": _checked(2 * logical), "padded_ops": _checked(2 * padded),
    }


def _calibrated(record):
    _clock(record.get("host_clock"), _HOST)
    calibration = record.get("calibration")
    validate_calibration(calibration)
    return calibration["id"]


# Packed W8 slabs contain one 1024-byte tile per K32 and two 32-word
# metadata vectors per K2048 group. X and Y carry live FP32 values only.
def _ranges(m, k):
    weight = ((m + 31) // 32) * (((k + 31) // 32) * 1024 + ((k + 2047) // 2048) * 256)
    return weight, 4 * k * 256, 4 * m * 256


_PAYLOADS = {_ranges(m, k): count for (m, k), count in _BODY.items()}
_CONTROLS = ("projection", "mapped_minimal", "no_payload", "reuse_one", "reuse_many")
_CALL = {"seq", "mapping", "ranges", "coherent", "validated", "status", "host", "dsp"}
_HOST_CALL = {"source", "submit", "worker", "return", "cache_ns"}
_LOCK = ("acquire", "locked_start", "locked_end", "release")
_DSP_CALL = {"source", "entry", "exit", "wraps", *_LOCK}


def _payload(call, name, seq, controls, payloads):
    _record(call, "TransportControl", _CALL)
    _require(_same(call["seq"], seq), "SequenceMismatch", seq)
    _require(call["coherent"] is True and call["validated"] is True and call["status"] == "ok", "TransportControl")
    mapping, ranges = call["mapping"], _array(call["ranges"], "TransportControl")
    if name == "no_payload":
        _require(mapping is None and not ranges, "TransportControl")
        return
    _require(_uint(mapping, reason="TransportControl") < _CALLS, "TransportControl")
    _require(len(ranges) == 3 and all(type(size) is int for size in ranges), "TransportControl")
    if name in ("projection", "mapped_minimal"):
        _require(mapping == seq, "TransportControl")
    if name == "projection":
        payloads[tuple(ranges)] += 1
    else:
        _require(ranges == controls["projection"][mapping]["ranges"], "TransportControl")
        if name == "reuse_many":
            _require(mapping == controls["reuse_one"][0]["mapping"], "TransportControl")


def _rpc_times(call, projection):
    host = _record(call["host"], "RawInterval", _HOST_CALL)
    dsp = _record(call["dsp"], "RawInterval")
    _require(host["source"] == _HOST and dsp.get("source") == _DSP, "ClockDomain")
    submit, worker, returned = (_uint(host[key]) for key in ("submit", "worker", "return"))
    _require(submit <= worker <= returned and submit < returned, "RawInterval")
    if host["cache_ns"] is not None:
        _require(_uint(host["cache_ns"]) <= returned - submit, "RawInterval")
    entry, elapsed = _interval(dsp, 32, "entry", "exit")
    _record(dsp, "DspScope", _DSP_CALL)
    # Compare durations, never absolute timestamps across clocks. Reject a
    # locally impossible RPC before its deficit can disappear in the sum.
    _require(_checked(elapsed * 1000) <= returned - worker, "DspScope")
    if projection:
        acquire, begin, end, release = ((_uint(dsp[key], 32, reason="DspScope") - entry) % (1 << 32)
                                        for key in _LOCK)
        _require(acquire <= begin < end <= release <= elapsed, "DspScope")
        locked = end - begin
    else:
        _require(all(dsp[key] is None for key in _LOCK), "DspScope")
        locked = 0
    return submit, returned, worker - submit, entry, elapsed, locked


def validate_transport(record):
    """Contrast serialized RPC controls; wait minus locked wall is unattributed."""
    _record(record, "TransportControl")
    calibration_id = _calibrated(record)
    _require(record.get("calibration_id") == calibration_id, "UncalibratedClock")
    _record(record, "TransportControl", {"host_clock", "calibration", "calibration_id", "controls", "claim"})
    controls = _record(record["controls"], "TransportControl", set(_CONTROLS))
    payloads, waits, timeline = Counter(), {}, []
    delay = elapsed_us = locked_us = 0
    for name in _CONTROLS:
        calls = _array(controls[name], "TransportControl")
        _require(len(calls) == (1 if name == "reuse_one" else _CALLS), "TransportControl", name)
        wait = previous = 0
        for seq, call in enumerate(calls):
            _payload(call, name, seq, controls, payloads)
            submit, returned, worker, entry, elapsed, locked = _rpc_times(call, name == "projection")
            _require(previous <= submit, "RawInterval")
            previous = returned
            timeline.append((submit, returned, entry, elapsed))
            wait = _checked(wait + returned - submit)
            if name == "projection":
                delay = _checked(delay + worker)
                elapsed_us = _checked(elapsed_us + elapsed)
                locked_us = _checked(locked_us + locked)
        waits[name] = wait
    _require(payloads == _PAYLOADS, "TransportControl")
    # Dictionary order is immaterial. The two native timelines must both be
    # serial in submission order, even when the u32 DSP timer crosses zero.
    timeline.sort()
    origin = timeline[0][2]
    last_return = last_exit = 0
    for submit, returned, entry, elapsed in timeline:
        offset = (entry - origin) % (1 << 32)
        _require(last_return <= submit, "RawInterval")
        _require(last_exit <= offset and offset + elapsed <= 1 << 32, "DspScope")
        last_return, last_exit = returned, offset + elapsed

    residual = waits["projection"] - _checked(locked_us * 1000)
    claim = _record(record["claim"], "ResidualAttribution")
    _require(claim.get("basis") == "difference_of_native_durations", "ClockDomain")
    _require(_same(claim.get("residual_ns"), residual), "ResidualMismatch")
    _expect(claim, {"category": "unattributed", "driver_dma": None, "physical_dram_bytes": None},
            "ResidualAttribution")
    components = _array(claim.get("possible_components"), "ResidualAttribution")
    _require(len(components) == 4 and {_text(item, "ResidualAttribution") for item in components}
             == {"driver", "cache", "worker", "dsp_setup"}, "ResidualAttribution")
    _record(claim, "ResidualAttribution", {"basis", "category", "residual_ns", "possible_components",
                                           "driver_dma", "physical_dram_bytes"})
    return {
        "rpc_wait_ns": waits["projection"], "locked_total_us": locked_us, "rpc_outside_dsp_ns": residual,
        "category": "unattributed", "driver_dma": None, "physical_dram_bytes": None,
        "worker_delay_ns": delay, "dsp_entry_to_exit_us": elapsed_us, "control_wait_ns": waits,
    }


_ROUTES = {"m6": "hmx-q8-method6", "m14": "hmx-q8-method14", "cpu": "cpu"}
_HMX = {"device": "cdsp", "implementation": "hmx.w8", "mode": 7, "tag": "HMI1"}
_ABI = {
    _ROUTES["m6"]: {**_HMX, "method": "0x06030200", "reply_bytes": 116, "profile_version": None},
    _ROUTES["m14"]: {**_HMX, "method": "0x0e030200", "reply_bytes": 116 + 156, "profile_version": 1},
    "cpu": {"device": "cpu", "implementation": "cpu.q8_0", "mode": None, "tag": None,
            "method": None, "reply_bytes": None, "profile_version": None},
}
_EVENT = _ABI["cpu"].keys() | {"seq", "completed_seq", "m", "k", "n", "checked", "status", "unlock_rc"}


def validate_route(record):
    """Check forced or traceable automatic placement against every reply."""
    _record(record, "UntraceableRoute", {"requested", "selected", "reported", "reason", "profile_out", "events"})
    requested = _text(record["requested"], "UntraceableRoute")
    selected = _text(record["selected"], "UntraceableRoute")
    _require(selected in _ABI and record["reported"] == selected, "RouteMismatch")
    if requested == "auto":
        _text(record["reason"], "UntraceableRoute")
    else:
        _require(requested == selected, "ForcedFallback")
        _require(record["reason"] is None, "UntraceableRoute")
    _require(record["profile_out"] is (selected == _ROUTES["m14"]), "RouteMismatch")
    events = _array(record["events"], "UntraceableRoute")
    _require(events and _record(events[-1], "HeadCount").get("m") == 128000, "HeadCount")
    tile = 16 if selected == "cpu" else 256
    counts, paths = Counter(), Counter()
    for seq, event in enumerate(events):
        _record(event, "RouteMismatch")
        _text(event.get("device"), "MissingDevice")
        _text(event.get("implementation"), "MissingImplementation")
        _record(event, "RouteMismatch", _EVENT)
        _require(_same(event["seq"], seq), "SequenceMismatch", seq)
        head = seq == len(events) - 1
        executed = "cpu" if head else selected
        _expect(event, _ABI[executed], "RouteMismatch")
        cpu = executed == "cpu"
        _require(_same(event["status"], 0) and _same(event["unlock_rc"], None if cpu else 0), "DispatchStatus", seq)
        m, k, n = (_uint(event[key], 32, positive=True) for key in ("m", "k", "n"))
        _require(_same(event["completed_seq"], seq) and _same(event["checked"], m * n), "CompletionMismatch", seq)
        if head:
            _require((m, k, n) == (128000, 2048, 1), "HeadShape")
        else:
            _require(m < 128000, "HeadCount")
            _require((m, k) in _BODY and n == tile, "ShapeMismatch", seq)
            counts[m, k] += 1
        paths["cpu" if cpu else "hmx"] += 1
    for shape, count in _BODY.items():
        _require(counts[shape] == count * (256 // tile), "InventoryMismatch", shape)
    return {"executed": selected, "path_counts": dict(paths), "rpc_calls": paths["hmx"]}


_MODEL = {"model_sha256": "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4",
          "model_bytes": 1_846_240_768}
_WORKLOAD = {
    "target": "aarch64-linux-gnu", "cpu": "cortex_a78c", "optimize": "ReleaseFast", "threads": 4,
    "placement": False, "warmups": 1, "tokens": 256, "sequences": 1, "decode_tokens": 128,
    "cached_tokens": 0, "logits": "last",
}
_DIGESTS = ("host_sha256", "skeleton_sha256", "input_sha256")
_METADATA = ("board", "power_policy", "thermal_regime")
_SETTINGS = _MODEL.keys() | _WORKLOAD.keys() | {*_DIGESTS, *_METADATA, "seed", "affinity", "phase"}
_RUN = {"role", "id", "samples", "settings", "temperature_mc", "calibration_id"}
_SAMPLE = {"id", "pair", "start", "end", "wraps", "dropped_events", "route", "fence"}
_PHASES = {"body", "cpu_stages", "head"}


def _run_settings(run, role, calibration_id):
    _require("calibration_id" in run and run["calibration_id"] == (None if role == "cpu" else calibration_id),
             "UncalibratedClock")
    if role == "m14":
        hap = _record(run.get("hap"), "MissingTelemetry", {"power_get_rc", "clk_freq_hz", "dcvs_enabled"})
        for value in hap.values():
            _uint(value, 32, reason="MissingTelemetry")
        _require(hap["power_get_rc"] == 0 and hap["clk_freq_hz"] > 0 and hap["dcvs_enabled"] <= 1,
                 "MissingTelemetry")
    _record(run, "RunMetadata", _RUN | {"hap"} if role == "m14" else _RUN)
    temp = run["temperature_mc"]
    _require(type(temp) is int and -273150 <= temp < 1 << 31, "RunMetadata")
    settings = _record(run["settings"], "RunMetadata", _SETTINGS)
    _expect(settings, _MODEL, "ModelMismatch")
    _require(settings["phase"] == "input_ids_to_fenced_logits_and_state", "PhaseDefinition")
    _expect(settings, _WORKLOAD, "PairSettings")
    _uint(settings["seed"], reason="RunMetadata")
    for key in _METADATA:
        _text(settings[key], "RunMetadata")
    for key in _DIGESTS:
        _require(re.fullmatch(r"[0-9a-f]{64}", _text(settings[key], "RunMetadata")), "RunMetadata", key)
    cores = _array(settings["affinity"], "RunMetadata")
    _require(cores == [0, 1, 2, 3] and all(type(core) is int for core in cores), "PairSettings")
    return settings


def _coverage(phases, start, elapsed):
    spans = {}
    for phase in _array(phases, "PhaseDefinition"):
        _record(phase, "PhaseDefinition", {"id", "start", "end"})
        name = _text(phase["id"], "PhaseDefinition")
        _require(name in _PHASES and name not in spans, "PhaseDefinition")
        begin, end = ((_uint(phase[key]) - start) % (1 << 64) for key in ("start", "end"))
        _require(begin < end <= elapsed, "PhaseNesting")
        spans[name] = (begin, end)
    _require(spans.keys() == _PHASES, "PhaseDefinition")
    covered = previous = 0
    for begin, end in sorted(spans.values()):
        _require(previous <= begin, "PhaseNesting")
        covered += end - begin
        previous = end
    _require(previous == spans["head"][1], "PhaseNesting")
    _require(covered * 100 >= elapsed * 95, "UnderCoverage")
    return covered


def _sample(sample, role, timeline):
    start, elapsed = _interval(sample, 64)
    _require(elapsed > 0, "RawInterval")
    timeline.append((start, elapsed))
    _require(_same(sample.get("dropped_events"), 0), "DroppedEvents")
    route = sample.get("route")
    report = validate_route(route)
    _require(route["requested"] == report["executed"] == _ROUTES[role], "MissingControl")
    # For prefill the endpoint itself is the fence, including the CPU head.
    _fence(sample.get("fence"), len(route["events"]), 64, start, elapsed, elapsed)
    _require(("phases" in sample) == (role == "m14"), "PhaseDefinition")
    _record(sample, "MissingSamples", _SAMPLE | {"phases"} if role == "m14" else _SAMPLE)
    return elapsed


def _observations(evidence, calibration_id):
    runs = _array(evidence.get("runs"), "MissingControl")
    _require(len(runs) == len(_ROUTES), "MissingControl")
    ids, roles, timeline = set(), set(), []
    settings = None
    observations, covered = {}, {}
    for run in runs:
        _record(run, "MissingControl")
        role = _text(run.get("role"), "MissingControl")
        _require(role in _ROUTES and role not in roles, "MissingControl")
        roles.add(role)
        run_id = _text(run.get("id"), "RunMetadata")
        _require(run_id not in ids, "DuplicateRecord")
        ids.add(run_id)
        samples = _array(run.get("samples"), "MissingSamples")
        _require(len(samples) >= 2, "MissingSamples")
        current = _run_settings(run, role, calibration_id)
        _require(settings is None or settings == current, "PairSettings")
        settings = current
        for sample in samples:
            _record(sample, "MissingSamples")
            sample_id = _text(sample.get("id"), "MissingSamples")
            _require(sample_id not in ids, "DuplicateRecord")
            ids.add(sample_id)
            pair = _text(sample.get("pair"), "PairMismatch")
            group = observations.setdefault(pair, {})
            _require(role not in group, "PairMismatch")
            elapsed = _sample(sample, role, timeline)
            group[role] = (sample_id, elapsed)
            if role == "m14":
                covered[pair] = _coverage(sample["phases"], sample["start"], elapsed)
    _disjoint(timeline, 64, "RawInterval")
    return observations, covered


def validate_baseline(evidence, comparison):
    """Join every submitted pair to the independent raw log, not to other claims."""
    _record(evidence, "EvidenceMismatch")
    _record(comparison, "EvidenceMismatch", {"kind", "basis", "decision_metric", "pairs"})
    kind = evidence.get("kind")
    _require(kind in ("synthetic", "measured") and comparison["kind"] == kind, "EvidenceMismatch")
    _require(comparison["basis"] == "paired_m14_minus_m6", "InstrumentationCost")
    _require(comparison["decision_metric"] == "fenced_wall", "HardwareActivity")
    calibration_id = _calibrated(evidence)
    observations, covered = _observations(evidence, calibration_id)
    _record(evidence, "EvidenceMismatch", {"kind", "host_clock", "calibration", "runs"})
    pairs = _array(comparison["pairs"], "PairMismatch")
    _require(len(pairs) == len(observations), "PairMismatch")
    deltas, cpu, unaccounted = {}, {}, {}
    for pair in pairs:
        _record(pair, "PairMismatch")
        key = _text(pair.get("id"), "PairMismatch")
        _require(key in observations and key not in deltas, "PairMismatch")
        group = observations[key]
        _require(group.keys() == _ROUTES.keys(), "PairMismatch")
        for role, (sample_id, _) in group.items():
            _require(pair.get(role) == sample_id, "PairMismatch", role)
        delta = group["m14"][1] - group["m6"][1]
        _require(_same(pair.get("delta_ns"), delta), "InstrumentationCost")
        _record(pair, "PairMismatch", {"id", "m6", "m14", "cpu", "delta_ns"})
        deltas[key] = delta
        cpu[key] = group["cpu"][1]
        unaccounted[key] = group["m14"][1] - covered[key]
    return {
        "kind": kind, "decision_metric": "fenced_wall", "paired_delta_ns": deltas,
        "mean_delta_ns": _mean(sum(deltas.values()), len(deltas)), "cpu_wall_ns": cpu,
        "covered_ns": covered, "unaccounted_ns": unaccounted,
    }

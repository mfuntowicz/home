"""Offline H5.2B ledgers. Synthetic observations never establish driver support."""

import re
from dataclasses import dataclass
from typing import Optional


__all__ = ["validate_mapping", "validate_ownership"]

_MODEL = {"model_sha256": "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4",
          "model_bytes": 1_846_240_768}
_PACK = {"packing_revision": 1, "transform": 0}
_BODY = {
    (7680, 2048): 48, (2048, 7680): 24, (2048, 2048): 35,
    (6144, 2048): 13, (512, 2048): 22, (16, 2048): 11,
}
_INVENTORY = tuple(shape for shape, count in _BODY.items() for _ in range(count))
_TOKENS = 256


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _record(value, reason, keys=None):
    _require(type(value) is dict, reason)
    _require("va" not in value and not ("iova" in value and keys is not None and "iova" not in keys),
             "RawAddress")
    _require(keys is None or value.keys() == keys, reason)
    return value


def _array(value, reason):
    _require(type(value) is list, reason)
    return value


def _same(value, expected):
    # The only vectors in the wire comparisons are integer shapes and strides.
    return (type(value) is type(expected) and value == expected
            and (type(value) is not list or all(type(n) is int for n in value)))


def _expect(record, fields, reason):
    for key, value in fields.items():
        _require(key in record and _same(record[key], value), reason)


def _uint(value, bits=64, *, positive=False, reason="CounterRange"):
    _require(type(value) is int and (1 if positive else 0) <= value < 1 << bits, reason)
    return value


def _u32(value, *, positive=False):
    _require(type(value) is int and value >= (1 if positive else 0), "InvalidRange")
    _require(value < 1 << 32, "Overflow")
    return value


def _checked(total):
    _require(0 <= total < 1 << 64, "CounterOverflow")
    return total


def _w8(m, k):
    # M32 slabs: K32 code tiles followed by scale and correction vectors
    # for each K2048 group, including the final partial group.
    scale = ((k + 31) // 32) * 1024
    slab = scale + ((k + 2047) // 2048) * 256
    return scale, slab, ((m + 31) // 32) * slab


_SESSION = {"generation", "device_id", "persistent", "address_bits", "page_bytes", "max_mappings",
            "max_map_bytes", "iova_bytes", "control_bytes"}
_TRIAL = {"scope", "session", "route", "mappings", "weights", "calls"}
_MEMORY = {"peak_pss_bytes", "vtcm_granted_bytes", "vtcm_scratch_peak_bytes"}
_EXECUTED = _TRIAL | _MEMORY | {"cold", "warm", "cpu_decode"}
_MAPPING = {"arena", "handle", "generation", "capacity", "alignment", "rights", "owner", "cache_policy",
            "domain", "iova", "map_rc", "map_ns", "unmap_rc"}
_VIEW = {"role", "mapping", "generation", "offset", "extent", "rights", "dtype", "rank", "shape",
         "strides", "scale_group", "scale_offset"}
_WEIGHT_VIEW = _VIEW | {"name_id"}
_KEY = {"model_sha256", "name_id", "packing_revision", "shape", "strides", "scale_group", "transform",
        "device_id", "generation"}
_CALL = {"seq", "name_id", "weight", "input", "result", "copies", "staged_w_bytes", "cache", "stub"}


def _session(value, previous):
    session = _record(value, "InvalidMapping", _SESSION)
    _require(_uint(session["generation"], reason="StaleGeneration") > previous, "StaleGeneration")
    _require(type(session["persistent"]) is bool, "MappingUnsupported")
    _expect(session, {"device_id": 75, "address_bits": 32, "page_bytes": 4096}, "InvalidMapping")
    _require(_same(session["control_bytes"], 64), "MissingStubEvidence")
    _u32(session["max_mappings"])
    _u32(session["max_map_bytes"])
    _require(_uint(session["iova_bytes"]) <= 1 << 32, "Overflow")
    return session


def _insufficient(session, shapes):
    # A denial needs a resource bound, not just a failed choice of cuts.
    # Both reusable FP32 buffers and all immutable slabs must fit at once.
    page = session["page_bytes"]
    limit = session["max_map_bytes"] // page * page
    total = largest = x = y = 0
    for m, k in shapes:
        extent = _w8(m, k)[2]
        total += extent
        largest = max(largest, extent)
        x = max(x, 4 * _TOKENS * k)
        y = max(y, 4 * _TOKENS * m)
    weights = (total + page - 1) // page * page
    return (limit < max(largest, x + y) or (session["max_mappings"] - 1) * limit < weights
            or weights + x + y > session["iova_bytes"])


def _route(value, session, shapes):
    route = _record(value, "UntraceableRoute", {"requested", "selected", "reported", "reason", "status"})
    requested, selected = route["requested"], route["selected"]
    _require(requested in ("mapped", "auto"), "UntraceableRoute")
    _require(selected == route["reported"], "RouteMismatch")
    if requested == "mapped":
        _require(selected in ("mapped", None), "ForcedFallback")
    if route["status"] == "ok":
        _require(selected is not None, "FailureMasked")
        _require(selected == "mapped", "RouteMismatch")
        _require(requested == "mapped" and route["reason"] is None, "UntraceableRoute")
        _require(session["persistent"], "MappingUnsupported")
        return True

    _require(route["reason"] in ("MappingUnsupported", "InsufficientCapacity"), "UntraceableRoute")
    if requested == "mapped":
        _require(route["status"] == "unsupported" and selected is None, "FailureMasked")
    else:
        _require(route["status"] == "limited" and selected == "hmx-q8-method6", "RouteMismatch")
    if session["persistent"]:
        _require(route["reason"] == "InsufficientCapacity" and _insufficient(session, shapes), "FalseLimitation")
    else:
        _require(route["reason"] == "MappingUnsupported", "FalseLimitation")
    return False


def _disjoint(spans):
    spans.sort()
    end = 0
    for start, stop in spans:
        _require(end <= start, "Overlap")
        end = stop


def _mappings(mappings, session, metrics):
    _require(len(mappings) <= session["max_mappings"], "MappingLimit")
    handles, spans = set(), []
    io_count = 0
    for mapping in mappings:
        _record(mapping, "InvalidMapping", _MAPPING)
        _require(_same(mapping["generation"], session["generation"]), "StaleGeneration")
        handle = _uint(mapping["handle"], positive=True, reason="InvalidMapping")
        _require(handle not in handles, "DuplicateHandle")
        handles.add(handle)
        _require(mapping["owner"] == "session" and mapping["cache_policy"] == "explicit", "InvalidMapping")
        _require(mapping["domain"] == "shared_ddr", "MemoryDomain")
        if mapping["arena"] == "weight":
            _require(mapping["rights"] == "r", "MutableWeight")
        else:
            _require(mapping["arena"] == "activation", "InvalidMapping")
            _require(mapping["rights"] == "rw", "PermissionDenied")
            io_count += 1

        size = _u32(mapping["capacity"], positive=True)
        base = _u32(mapping["iova"])
        # The exclusive end may be 2**32; only the last byte is addressed.
        _require(base + size <= 1 << 32, "Overflow")
        alignment = _uint(mapping["alignment"], 32, reason="Misaligned")
        _require(alignment >= 128 and alignment & (alignment - 1) == 0, "Misaligned")
        page = session["page_bytes"]
        _require(size % page == base % page == base % alignment == 0, "Misaligned")
        _require(size <= session["max_map_bytes"], "MappingLimit")
        _require(_same(mapping["map_rc"], 0), "MapFailed")
        _require(_same(mapping["unmap_rc"], 0), "UnmapFailed")
        spans.append((base, base + size))
        metrics["map_ns"] = _checked(metrics["map_ns"] + _uint(mapping["map_ns"]))
        metrics["peak_mapped_bytes"] = _checked(metrics["peak_mapped_bytes"] + size)
    _disjoint(spans)
    _require(io_count == 1 and len(mappings) > io_count, "InvalidMapping")
    _require(metrics["peak_mapped_bytes"] <= session["iova_bytes"], "IovaExhausted")


def _view(view, mappings, role, rows, cols):
    weight = role == "weight"
    _record(view, "InvalidMapping", _WEIGHT_VIEW if weight else _VIEW)
    index = _uint(view["mapping"], 32, reason="InvalidMapping")
    _require(index < len(mappings), "InvalidMapping")
    mapping = mappings[index]
    _require(_same(view["generation"], mapping["generation"]), "StaleGeneration")
    _require(view["role"] == role and mapping["arena"] == ("weight" if weight else "activation"),
             "PermissionDenied")
    _require(view["rights"] == ("w" if role == "result" else "r"),
             "MutableWeight" if weight else "PermissionDenied")
    start, size = _u32(view["offset"]), _u32(view["extent"], positive=True)
    end = _u32(start + size)
    _require(end <= mapping["capacity"], "OutOfBounds")
    _require(start % mapping["alignment"] == 0, "Misaligned")
    _require(view["dtype"] == ("w8" if weight else "fp32"), "UnsupportedDtype")
    _require(_same(view["rank"], 2) and _same(view["shape"], [rows, cols]), "InventoryMismatch")
    if weight:
        scale, slab, extent = _w8(rows, cols)
        strides, group = [slab, 1024], 2048
    else:
        scale, group, strides, extent = 0, 0, [4 * cols, 4], 4 * rows * cols
    _require(_same(view["strides"], strides), "InvalidStride")
    _require(_same(view["scale_group"], group) and _same(view["scale_offset"], scale), "InvalidScale")
    _require(size == extent, "InvalidExtent")
    return mapping["iova"] + start, mapping["iova"] + end


def _readback(samples, view):
    scale = view["scale_offset"]
    boundaries = {0, scale - 1, scale, view["extent"] - 1}
    _require(len(_array(samples, "MissingBoundary")) == len(boundaries), "MissingBoundary")
    for sample in samples:
        _record(sample, "MissingBoundary", {"offset", "packed", "registered", "after_reuse"})
        offset = _uint(sample["offset"], 32, reason="MissingBoundary")
        _require(offset in boundaries, "MissingBoundary")
        boundaries.remove(offset)
        packed = _uint(sample["packed"], 8, reason="ReadbackMismatch")
        _require(_same(sample["registered"], packed), "ReadbackMismatch")
        _require(_same(sample["after_reuse"], packed), "WeightMutation")


def _charge(metrics, name, event, reason):
    _record(event, reason, {"bytes", "ns"})
    size, ns = _uint(event["bytes"]), _uint(event["ns"])
    metrics[name + "_bytes"] = _checked(metrics[name + "_bytes"] + size)
    metrics[name + "_ns"] = _checked(metrics[name + "_ns"] + ns)
    return size


def _registration(trial, shapes, metrics):
    weights, mappings = trial["weights"], trial["mappings"]
    _require(len(weights) == len(shapes), "InventoryMismatch")
    spans, segments = [], set()
    for name, ((m, k), item) in enumerate(zip(shapes, weights), 1):
        _record(item, "InventoryMismatch")
        _require("publish" in item, "MissingPublish")
        _require("key" in item, "CacheKeyMismatch")
        _require("samples" in item, "MissingBoundary")
        _record(item, "InventoryMismatch", {"view", "key", "samples", "copies", "publish"})
        view = item["view"]
        spans.append(_view(view, mappings, "weight", m, k))
        segments.add(view["mapping"])
        _require(_same(view["name_id"], name), "InventoryMismatch")
        key = _record(item["key"], "CacheKeyMismatch", _KEY)
        _expect(key, _PACK, "CacheKeyMismatch")
        _require(key["model_sha256"] == _MODEL["model_sha256"]
                 and _same(key["device_id"], trial["session"]["device_id"]), "CacheKeyMismatch")
        for field in ("name_id", "generation", "shape", "strides", "scale_group"):
            _require(_same(key[field], view[field]), "CacheKeyMismatch")

        extent = view["extent"]
        metrics["weight_bytes"] = _checked(metrics["weight_bytes"] + extent)
        copies = _array(item["copies"], "IncompleteWeightCopy")
        if trial["cold"]["mode"] == "direct":
            _require(not copies, "UnexpectedWeightCopy")
        else:
            _require(len(copies) <= 1, "RepeatedWeightCopy")
            _require(copies, "IncompleteWeightCopy")
            size = _charge(metrics, "cold_copy", copies[0], "IncompleteWeightCopy")
            _require(size <= extent, "RepeatedWeightCopy")
            _require(size == extent, "IncompleteWeightCopy")
        size = _charge(metrics, "cold_cache", item["publish"], "MissingPublish")
        _require(size == extent, "MissingPublish")
        _readback(item["samples"], view)
        metrics["readback_samples"] += len(item["samples"])
    _disjoint(spans)
    _require(len(segments) + 1 == len(mappings), "InvalidMapping")


def _stub(value, session, seq):
    stub = _record(value, "MissingStubEvidence", {"input_bytes", "device_id", "route", "completed_seq", "rc"})
    lengths = _array(stub["input_bytes"], "MissingStubEvidence")
    _require(lengths, "MissingStubEvidence")
    _require(len(lengths) == 1, "WeightResubmitted")
    inbound = _uint(lengths[0], reason="MissingStubEvidence")
    _require(inbound >= session["control_bytes"], "MissingStubEvidence")
    _require(inbound == session["control_bytes"], "WeightResubmitted")
    _require(stub["route"] == "mapped" and _same(stub["device_id"], session["device_id"]), "RouteMismatch")
    _require(_same(stub["completed_seq"], seq), "StaleCompletion")
    _require(_same(stub["rc"], 0), "DispatchFailed")


def _invocations(trial, shapes, metrics):
    calls, mappings = trial["calls"], trial["mappings"]
    _require(len(calls) == 2 * len(shapes), "InventoryMismatch")
    for seq, call in enumerate(calls):
        _record(call, "InventoryMismatch")
        _require("cache" in call, "MissingCoherence")
        _require("stub" in call, "MissingStubEvidence")
        _record(call, "InventoryMismatch", _CALL)
        _require(_same(call["seq"], seq), "SequenceMismatch")
        index = seq % len(shapes)
        m, k = shapes[index]
        view = trial["weights"][index]["view"]
        _require(_same(call["name_id"], view["name_id"]), "InventoryMismatch")
        binding = _record(call["weight"], "BindingMismatch", {"handle", "generation", "offset", "extent"})
        _require(_same(binding["generation"], view["generation"]), "StaleGeneration")
        _require(_same(binding["handle"], mappings[view["mapping"]]["handle"])
                 and _u32(binding["offset"]) == view["offset"]
                 and _u32(binding["extent"], positive=True) == view["extent"], "BindingMismatch")
        x, y = call["input"], call["result"]
        x0, x1 = _view(x, mappings, "input", _TOKENS, k)
        y0, y1 = _view(y, mappings, "result", _TOKENS, m)
        _require(x1 <= y0 or y1 <= x0, "Overlap")
        # These are two reusable buffers, not a per-projection allocation.
        _require(x["offset"] == calls[0]["input"]["offset"] and y["offset"] == calls[0]["result"]["offset"],
                 "BindingMismatch")
        _require(not _array(call["copies"], "WarmWeightCopy"), "WarmWeightCopy")
        _stub(call["stub"], trial["session"], seq)
        _require(_same(call["staged_w_bytes"], view["extent"]), "MemoryDomain")
        metrics["staged_w_bytes"] = _checked(metrics["staged_w_bytes"] + call["staged_w_bytes"])
        cache = _record(call["cache"], "MissingCoherence", {"w", "x", "y"})
        w_bytes = _charge(metrics, "warm_cache", cache["w"], "MissingCoherence")
        _require(w_bytes <= view["extent"], "MissingCoherence")
        _require(_charge(metrics, "warm_cache", cache["x"], "MissingPublish") == x["extent"], "MissingPublish")
        _require(_charge(metrics, "warm_cache", cache["y"], "MissingAcquire") == y["extent"], "MissingAcquire")


def _execution(trial, shapes, metrics, previous_end):
    _require(_MEMORY <= trial.keys(), "MissingMemory")
    _require("cpu_decode" in trial, "DecodeUnavailable")
    _record(trial, "MissingControl", _EXECUTED)
    decode = _record(trial["cpu_decode"], "DecodeUnavailable", {"source", "readable", "retained_packed_bytes"})
    _require(decode["source"] == "original_q8_0" and decode["readable"] is True, "DecodeUnavailable")
    _require(_same(decode["retained_packed_bytes"], 0), "DuplicateArena")
    metrics["peak_pss_bytes"] = _uint(trial["peak_pss_bytes"], positive=True, reason="MissingMemory")
    grant = _uint(trial["vtcm_granted_bytes"])
    scratch = _uint(trial["vtcm_scratch_peak_bytes"], positive=True, reason="MissingMemory")
    _require(scratch <= grant, "ScratchExhausted")
    metrics["vtcm_scratch_peak_bytes"] = scratch

    cold = _record(trial["cold"], "ColdCost", {"start", "end", "mode"})
    warm = _record(trial["warm"], "WarmCost", {"start", "end", "maps"})
    _require(cold["mode"] in ("direct", "copy"), "ColdCost")
    _require(not _array(warm["maps"], "WarmRemap"), "WarmRemap")
    start, registered = _uint(cold["start"]), _uint(cold["end"])
    ready, end = _uint(warm["start"]), _uint(warm["end"])
    _require(start < registered and ready < end, "RawInterval")
    _require(previous_end <= start and registered <= ready, "PhaseOverlap")
    metrics["cold_ns"], metrics["warm_ns"] = registered - start, end - ready
    _mappings(trial["mappings"], trial["session"], metrics)
    _registration(trial, shapes, metrics)
    cold_cost = _checked(metrics["map_ns"] + metrics["cold_copy_ns"] + metrics["cold_cache_ns"])
    _require(cold_cost <= metrics["cold_ns"], "ColdCost")
    _invocations(trial, shapes, metrics)
    _require(metrics["warm_cache_ns"] <= metrics["warm_ns"], "WarmCost")
    return end


def validate_mapping(record):
    """Reconcile a forced pilot and, if supported, the complete body inventory."""
    _record(record, "EvidenceMismatch", _MODEL.keys() | _PACK.keys() | {
        "kind", "promoted", "tokens", "clock", "dropped_events", "driver_dma_bytes", "physical_dram_bytes", "trials"})
    _require(record["kind"] == "synthetic" and record["promoted"] is False, "PromotionForbidden")
    _expect(record, _MODEL, "ModelMismatch")
    _expect(record, _PACK, "PackingMismatch")
    _require(_same(record["tokens"], _TOKENS), "InventoryMismatch")
    _require(_same(record["dropped_events"], 0), "DroppedEvents")
    _require(record["driver_dma_bytes"] is None and record["physical_dram_bytes"] is None, "TrafficAttribution")
    clock = _record(record["clock"], "ClockSource", {"source", "unit"})
    _require(clock["source"] == "CLOCK_MONOTONIC", "ClockSource")
    _require(clock["unit"] == "ns", "TimeUnitMismatch")

    trials = _array(record["trials"], "MissingControl")
    _require(1 <= len(trials) <= 2, "MissingControl")
    report = {"kind": record["kind"], "promoted": False, "driver_dma_bytes": None, "physical_dram_bytes": None}
    generation = previous_end = 0
    for index, trial in enumerate(trials):
        _record(trial, "MissingControl")
        _require(_TRIAL <= trial.keys() and trial["scope"] == ("projection" if index == 0 else "inventory"),
                 "MissingControl")
        shapes = _INVENTORY[:1] if index == 0 else _INVENTORY
        session = _session(trial["session"], generation)
        generation = session["generation"]
        route = trial["route"]
        executed = _route(route, session, shapes)
        if index == 0:
            _require(len(trials) == (2 if executed else 1), "MissingControl")
        metrics = {
            "route": route["selected"], "status": route["status"], "reason": route["reason"],
            "projections": len(_array(trial["weights"], "InventoryMismatch")), "weight_bytes": 0,
            "map_count": len(_array(trial["mappings"], "InvalidMapping")), "map_ns": 0,
            "cold_ns": None, "cold_copy_bytes": 0, "cold_copy_ns": 0, "cold_cache_bytes": 0, "cold_cache_ns": 0,
            "readback_samples": 0, "peak_mapped_bytes": 0, "peak_pss_bytes": None, "vtcm_scratch_peak_bytes": None,
            "warm_ns": None, "warm_calls": len(_array(trial["calls"], "InventoryMismatch")),
            "warm_copy_bytes": 0, "stub_weight_bytes": 0, "warm_cache_bytes": 0, "warm_cache_ns": 0,
            "staged_w_bytes": 0,
        }
        if executed:
            previous_end = _execution(trial, shapes, metrics, previous_end)
        else:
            # A preflight selection is not evidence that the fallback ran.
            _record(trial, "FailureMasked", _TRIAL)
            _require(not trial["mappings"] and not trial["weights"] and not trial["calls"], "FailureMasked")
        for key, value in metrics.items():
            report.setdefault(key, []).append(value)
    return report


_EVENTS = {
    "allocate": {"op", "id", "arena", "requested", "granted"},
    "map": {"op", "id", "handle", "rc"}, "seal": {"op", "id"},
    "produce": {"op", "id", "slot_generation", "value"}, "publish": {"op"},
    "submit": {"op", "generation", "slot_generation", "weight", "activation", "seq", "observed"},
    "complete": {"op", "generation", "slot_generation", "activation", "seq", "rc"},
    "acquire": {"op"}, "consume": {"op", "observed"},
    "unmap": {"op", "id", "rc"}, "release": {"op", "id"},
    "reset": {"op", "generation", "quiesced"},
}


@dataclass
class _Allocation:
    arena: str
    granted: int
    handle: Optional[int] = None
    sealed: bool = False
    quarantined: bool = False


class _Slot:
    """One serial echo slot. Submission and completion do not synchronize caches."""

    def __init__(self):
        self.phase = "idle"
        self.seq = self.generation = 0
        self.handle = None
        self.host_x = self.dsp_x = self.dsp_y = self.host_y = None

    def produce(self, event, allocation):
        _require(allocation.arena == "activation", "MutableWeight")
        _require(allocation.granted >= 4, "OutOfBounds")
        _require(self.phase == "idle", "Busy")
        generation = _uint(event["slot_generation"], reason="StaleGeneration")
        _require(generation > self.generation, "StaleGeneration")
        value = event["value"]
        _require(type(value) is str and re.fullmatch(r"[0-9a-f]{8}", value), "DataCorruption")
        self.generation, self.handle = generation, allocation.handle
        self.host_x = value
        self.phase = "produced"

    def transfer(self, event, generation, handles):
        op = event["op"]
        if op == "publish":
            _require(self.phase == "produced", "MissingPublish")
            self.dsp_x = self.host_x
            self.phase = "published"
        elif op == "submit":
            _require(self.phase == "published", "MissingPublish")
            _require(_same(event["generation"], generation)
                     and _same(event["slot_generation"], self.generation), "StaleGeneration")
            _require(_same(event["seq"], self.seq), "SequenceMismatch")
            weight = handles.get(_uint(event["weight"], reason="InvalidMapping"))
            _require(weight is not None and weight.arena == "weight"
                     and _same(event["activation"], self.handle), "InvalidMapping")
            _require(weight.sealed, "MutableWeight")
            _require(event["observed"] == self.dsp_x, "DataCorruption")
            self.phase = "submitted"
        elif op == "complete":
            _require(self.phase == "submitted" and _same(event["generation"], generation)
                     and _same(event["slot_generation"], self.generation) and _same(event["seq"], self.seq)
                     and _same(event["activation"], self.handle), "StaleCompletion")
            if event["rc"] != 0:
                self.phase = "idle"
                return
            self.dsp_y = self.dsp_x
            self.phase = "completed"
        elif op == "acquire":
            _require(self.phase == "completed", "Busy")
            self.host_y = self.dsp_y
            self.phase = "acquired"
        else:  # consume
            _require(self.phase == "acquired", "MissingAcquire")
            _require(event["observed"] == self.host_y == self.host_x, "DataCorruption")
            self.seq += 1
            self.phase = "idle"


def validate_ownership(record):
    """Replay a generation-scoped map table, echo slot and rollback ledger."""
    _record(record, "InvalidMapping", {"generation", "requested", "outcome", "events"})
    generation = _uint(record["generation"], positive=True, reason="StaleGeneration")
    _require(record["requested"] == "mapped", "UntraceableRoute")
    outcome = _record(record["outcome"], "FailureMasked", {"status", "route", "reason"})
    live, handles, released = {}, {}, set()
    slot = _Slot()
    failure = None
    completed = releases = 0
    for event in _array(record["events"], "InvalidMapping"):
        op = _record(event, "InvalidMapping").get("op")
        _require(type(op) is str and op in _EVENTS, "InvalidMapping")
        _record(event, "InvalidMapping", _EVENTS[op])
        _require(failure is None or op in ("unmap", "release", "reset"), "AfterFailure")
        if "rc" in event:
            rc = event["rc"]
            _require(type(rc) is int and (rc in (0, -5) or (op == "map" and rc == -28)), "InvalidMapping")
        if op == "reset":
            new = _uint(event["generation"], reason="StaleGeneration")
            _require(new > generation, "StaleGeneration")
            _require(event["quiesced"] is True, "Quarantined")
            _require(slot.phase == "idle", "Busy")
            for allocation in live.values():
                _require(allocation.quarantined, "IncompleteCleanup")
                # Confirmed teardown drops the device reference, not the host
                # allocation. A separate release is still owed for each grant.
                allocation.quarantined = False
            handles.clear()
            released.clear()
            generation, slot = new, _Slot()
            continue
        if "id" not in event:
            slot.transfer(event, generation, handles)
            if op == "complete" and rc != 0:
                failure = "DispatchFailed"
            elif op == "consume":
                completed += 1
            continue

        ident = _uint(event["id"], positive=True, reason="InvalidMapping")
        if op == "allocate":
            _require(ident not in live and ident not in released, "InvalidMapping")
            _require(event["arena"] in ("weight", "activation"), "InvalidMapping")
            requested = _u32(event["requested"], positive=True)
            granted = _u32(event["granted"])
            _require(granted <= requested, "InvalidRange")
            if granted:
                live[ident] = _Allocation(event["arena"], granted)
            if granted < requested:
                failure = "PartialAllocation" if granted else "AllocationFailed"
            continue

        if op == "release":
            _require(ident not in released, "DoubleRelease")
        allocation = live.get(ident)
        _require(allocation is not None, "InvalidMapping")
        _require(not allocation.quarantined, "Quarantined")
        if op == "map":
            _require(allocation.handle is None, "InvalidMapping")
            if rc != 0:
                _require(event["handle"] is None, "AfterFailure")
                failure = "IovaExhausted" if rc == -28 else "MapFailed"
            else:
                handle = _uint(event["handle"], positive=True, reason="InvalidMapping")
                _require(handle not in handles, "DuplicateHandle")
                handles[handle] = allocation
                allocation.handle = handle
        elif op == "release":
            _require(slot.phase == "idle", "Busy")
            _require(handles.get(allocation.handle) is None, "StillMapped")
            del live[ident]
            released.add(ident)
            releases += 1
        else:
            _require(handles.get(allocation.handle) is allocation, "InvalidMapping")
            if op == "seal":
                _require(allocation.arena == "weight" and not allocation.sealed, "MutableWeight")
                allocation.sealed = True
            elif op == "produce":
                slot.produce(event, allocation)
            else:  # unmap
                _require(slot.phase == "idle", "Busy")
                if rc == 0:
                    # Do not let a stale binding become valid again this epoch.
                    handles[allocation.handle] = None
                else:
                    allocation.quarantined = True
                    failure = failure or "UnmapFailed"

    _require(slot.phase == "idle", "Busy")
    _require(all(allocation.quarantined for allocation in live.values()), "IncompleteCleanup")
    _require(failure is not None or completed > 0, "FailureMasked")
    result = {"status": "failed" if failure else "ok", "route": None if failure else "mapped", "reason": failure}
    _require(result == outcome, "FailureMasked")
    return {**result, "generation": generation, "completed": completed, "releases": releases,
            "quarantined": sorted(live), "retained_bytes": _checked(sum(a.granted for a in live.values()))}

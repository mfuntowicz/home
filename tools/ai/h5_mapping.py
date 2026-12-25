"""Offline H5.2B ledgers. Synthetic observations never establish driver support."""

import hashlib
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


__all__ = ["validate_mapping", "validate_ownership", "validate_measured_candidate", "validate_measured_capture"]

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


# The v1 observation format is deliberately narrower than the portable
# simulator: one forced pilot, one inventory preflight and four real controls.
CONTROLS = ("echo", "short_alloc", "bad_map", "bad_unmap")
DENIALS = {"short_alloc": "PartialAllocation", "bad_map": "MapFailed", "bad_unmap": "UnmapFailed"}
_SCOPES = ("projection", "inventory")
_MODES = (*_SCOPES, *CONTROLS)
_PAGE = 4096
_SEGMENT_LIMIT = 256 << 20
_ATTENTION = range(2, 24, 2)
TENSORS = (
    [f"blk.{i}.ffn_{part}.weight" for i in range(24) for part in ("gate", "up")]
    + [f"blk.{i}.ffn_down.weight" for i in range(24)]
    + [f"blk.{i}.{part}.weight" for i in range(24)
       for part in (("attn_q", "attn_output") if i in _ATTENTION else ("shortconv.out_proj",))]
    + [f"blk.{i}.shortconv.in_proj.weight" for i in range(24) if i not in _ATTENTION]
    + [f"blk.{i}.attn_{part}.weight" for i in _ATTENTION for part in ("k", "v")]
    + [f"blk.{i}.attn_gate.weight" for i in _ATTENTION]
)


def _identical(a, b):
    """JSON equality without allowing true == 1 or 0.0 == 0."""
    if a is b:
        return True
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(_identical(v, b[k]) for k, v in a.items())
    if type(a) is list:
        return len(a) == len(b) and all(_identical(x, y) for x, y in zip(a, b))
    return a == b


def _text(value):
    return type(value) is str and bool(value.strip())


def scripts():
    # Only the installed capture code is read. In particular no recorded
    # artifact, command or sensor path is ever dereferenced during replay.
    names = ("h5_mapping_runner.py", "h5_mapping.py", "h5_timer_runner.py", "h5_timer_gate.py", "h5_profile_analyze.py")
    return {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in names}


_PROVENANCE = "InvalidProvenance"
_CPUS = {"0", "1", "2", "3"}
_META = {"started_unix_ns", "argv", "board", "files", "scripts", "build_info", "dsp_lib",
         "timeout_s", "budget_bytes", "commands"}


def _artifact(item, reason=_PROVENANCE):
    _record(item, reason, {"path", "bytes", "sha256"})
    _require(_text(item["path"]) and item["path"].startswith("/") and type(item["sha256"]) is str
             and re.fullmatch("[0-9a-f]{64}", item["sha256"]), reason)
    _uint(item["bytes"], positive=True, reason=reason)


def check_provenance(meta):
    """Check capture identity before launching any probe, and again offline."""
    _record(meta, _PROVENANCE)
    _require(_META <= meta.keys() <= _META | {"blocked"}, _PROVENANCE)
    _uint(meta["started_unix_ns"], positive=True, reason=_PROVENANCE)
    _uint(meta["timeout_s"], positive=True, reason=_PROVENANCE)
    budget = _uint(meta["budget_bytes"], positive=True, reason=_PROVENANCE)
    _require(budget <= 1536 << 20 and budget % (1 << 20) == 0, _PROVENANCE)
    lib = meta["dsp_lib"]
    _require(_text(lib) and lib.startswith("/") and not set(";:").intersection(lib), _PROVENANCE)
    argv = _array(meta["argv"], _PROVENANCE)
    _require(argv and all(map(_text, argv)) and Path(argv[0]).name == "h5_mapping_runner.py"
             and any(arg.split("=", 1)[0] == "--run" for arg in argv), _PROVENANCE)
    board = _record(meta["board"], _PROVENANCE, {"hostname", "machine", "kernel", "model", "cpus", "fastrpc",
                                                  "cdsp_images", "sdk", "host_clock_resolution_ns"})
    _require(board["machine"] == "aarch64" and all(_text(board[k]) for k in ("hostname", "kernel", "model"))
             and board["sdk"] is None, _PROVENANCE)
    resolution = board["host_clock_resolution_ns"]
    _require(type(resolution) in (int, float) and 0 < resolution <= 1e9 and math.isfinite(resolution), _PROVENANCE)
    for cpu in _record(board["cpus"], _PROVENANCE, _CPUS).values():
        _record(cpu, _PROVENANCE, {"CPU implementer", "CPU part", "Features"})
        _require(cpu["CPU implementer"] == "0x41" and cpu["CPU part"] == "0xd4b"
                 and _text(cpu["Features"]) and "asimddp" in cpu["Features"].split(), _PROVENANCE)
    _artifact(board["fastrpc"])
    if board["cdsp_images"] is not None:
        for image in _array(board["cdsp_images"], _PROVENANCE):
            _record(image, _PROVENANCE, {"name", "firmware", "state", "file"})
            _require(_text(image["name"]) and "cdsp" in image["name"].lower(), _PROVENANCE)
            if image["file"] is not None:
                _artifact(image["file"])

    files = _record(meta["files"], _PROVENANCE)
    _artifact(files.get("model"), "ModelMismatch")
    _expect(files["model"], {"sha256": _MODEL["model_sha256"], "bytes": _MODEL["model_bytes"]}, "ModelMismatch")
    binaries = {"probe": "hmx_mapping", "skeleton": "libhome_hmx_probe.so", "stock": "omni-bench"}
    _require(files.keys() == binaries.keys() | {"model"}, _PROVENANCE)
    _require(_text(meta["build_info"]) and meta["scripts"] == scripts(), _PROVENANCE)
    build = meta["build_info"].splitlines()
    _require(build[0] == "0.17.1" and any("443d69222de81c39c48b8167acb5fafb6f9affdd" in line for line in build)
             and "aarch64-linux-gnu cortex_a78c ReleaseFast / hexagonv75 +hvx128 +hmx HOME_HMX_MAPPING" in build,
             _PROVENANCE)
    for key, name in binaries.items():
        _artifact(files[key])
        _require(files[key]["sha256"] + "  " + name in build, _PROVENANCE)
    _require(files["skeleton"]["path"] == str(Path(lib) / binaries["skeleton"]), _PROVENANCE)
    for name, digest in meta["scripts"].items():
        _require(digest + "  tools/ai/" + name in build, _PROVENANCE)


def _command(meta, mode, generation, previous):
    keys = {"argv", "env", "exit", "timed_out", "timeout_s", "before_khz", "after_khz", "before", "after"}
    if mode in _SCOPES:
        keys.update(("failure", "missing_export"))
    cmd = _record(meta["commands"][mode], _PROVENANCE, keys)
    _expect(cmd, {"exit": 0, "timed_out": False, "timeout_s": meta["timeout_s"]}, _PROVENANCE)
    _require(cmd["argv"] == ["taskset", "-c", "0-3", meta["files"]["probe"]["path"], mode, str(meta["budget_bytes"])],
             _PROVENANCE)
    env = _record(cmd["env"], _PROVENANCE, {"DSP_LIBRARY_PATH", "HOME_LFM3_BACKBONE", "HOME_LFM3_MMPROJ",
                                            "HOME_LFM3_TOKENIZER", "LD_LIBRARY_PATH"})
    _expect(env, {"DSP_LIBRARY_PATH": meta["dsp_lib"], "HOME_LFM3_BACKBONE": meta["files"]["model"]["path"],
                  "HOME_LFM3_MMPROJ": None, "HOME_LFM3_TOKENIZER": None}, _PROVENANCE)
    _require(env["LD_LIBRARY_PATH"] is None or type(env["LD_LIBRARY_PATH"]) is str, _PROVENANCE)
    for phase in ("before", "after"):
        snap = _record(cmd[phase], _PROVENANCE, {"affinity", "at_ns", "policy", "temperatures_mc", "hotspot_mc", "fans"})
        _expect(snap, {"affinity": [0, 1, 2, 3]}, _PROVENANCE)
        _uint(snap["at_ns"], reason=_PROVENANCE)
        temps = snap["temperatures_mc"]
        if temps is None:
            _require(snap["hotspot_mc"] is None, _PROVENANCE)
        else:
            _require(_record(temps, _PROVENANCE) and all(type(t) is int for t in temps.values())
                     and _same(snap["hotspot_mc"], max(temps.values())), _PROVENANCE)
        if snap["policy"] is not None:
            for policy in _record(snap["policy"], _PROVENANCE, _CPUS).values():
                _record(policy, _PROVENANCE, {"scaling_governor", "scaling_max_freq", "scaling_min_freq"})
                _require(all(v is None or _text(v) for v in policy.values()), _PROVENANCE)
        if snap["fans"] is not None:
            _require(all(v is None or _text(v) for v in _record(snap["fans"], _PROVENANCE).values()), _PROVENANCE)
        for freq in _record(cmd[phase + "_khz"], _PROVENANCE, _CPUS).values():
            _require(freq is None or (_text(freq) and freq.isdecimal()), _PROVENANCE)
    _require(previous <= cmd["before"]["at_ns"] <= _uint(generation, positive=True, reason=_PROVENANCE)
             < cmd["after"]["at_ns"], _PROVENANCE)
    return cmd["after"]["at_ns"]


_REQUEST_FIELDS = ("seq", "slot_generation", "weight", "activation", "name_id", "offset", "extent",
                   "m", "k", "x_offset", "y_offset", "fd")
_ECHOED = ("version", "op", "generation", "seq", "slot_generation", "weight", "activation")
_KERNEL = {"kernel", "checked", "staged_w_bytes", "grant", "bias_skip", "panels", "x_packs", "kernel_status",
           "reused", "lock_rc", "unlock_rc", "power_rc", "clock_hz", "dcvs"}
_IO = {"input_word", "output_word", "cache_x_us", "cache_y_us"}
_PAYLOAD = _KERNEL | _IO | {"samples", "cache_w_us"}
_REPLY = set(_ECHOED) | _PAYLOAD | {"status", "arch", "input_bytes", "mapped", "relative_pages"}


def check_rpc(row, op, current_generation, mapped, *, status=0, **fields):
    """The same method-16 wire contract applies to retained stale denials."""
    reason = "StaleGeneration" if status == 4 else "InvalidRPC"
    _record(row, reason, {"scalar", "input_bytes", "reply_bytes", "request", "reply", "rc", "submit", "returned"})
    _expect(row, {"scalar": 0x10010100, "input_bytes": [64], "reply_bytes": 160, "rc": 0}, reason)
    expected = dict.fromkeys(_REQUEST_FIELDS, 0)
    expected.update(version=1, generation=current_generation, op=op)
    expected.update(fields)
    _expect(_record(row["request"], reason, expected.keys()), expected, reason)
    p = _record(row["reply"], reason, _REPLY)
    _expect(p, {"status": status, "arch": 75, "input_bytes": 64, "mapped": mapped}, reason)
    for key in _ECHOED:
        _require(_same(p[key], expected[key]), reason)
    pages = _array(p["relative_pages"], reason)
    _require(len(pages) == 8 and all(type(v) is int and 0 <= v < 1 << 20 for v in pages), reason)
    _require((op == 2 and expected["activation"]) or not any(pages), reason)
    for key in _PAYLOAD:
        _uint(p[key], 32, reason=reason)
    if status or op not in (3, 4, 5):
        _require(not any(p[k] for k in _PAYLOAD), reason)
    elif op == 3:
        _require(not any(p[k] for k in _KERNEL | _IO), reason)
    elif op == 5:
        _require(not any(p[k] for k in _KERNEL) and not p["samples"] and not p["cache_w_us"], reason)
    duration = _uint(row["returned"]) - _uint(row["submit"])
    _require(duration > 0 and (p["cache_w_us"] + p["cache_x_us"] + p["cache_y_us"]) * 1000 <= duration, reason)


def scratch_bytes(stride, k):
    # One panel, four activation packs, before the observed alignment skip.
    fixed = 2048 + 4 * 2048 * 4 + ((stride + 2047) & ~2047)
    slot = ((k + 2047) // 2048) * 8192
    sx = (k // 32) * 2048 + 2048
    return fixed + 4 * slot + 4 * sx


class _Layout:
    """Rebuild the greedy W8 cuts and the guarded, reusable activation pair."""

    def __init__(self, shapes):
        used = [0]
        self.placements = []
        self.scratch = 0
        self.oracle = 0
        for m, k in shapes:
            _, stride, extent = _w8(m, k)
            if used[-1] + extent > _SEGMENT_LIMIT:
                used.append(0)
            self.placements.append((len(used) - 1, used[-1]))
            used[-1] += extent
            self.scratch = max(self.scratch, scratch_bytes(stride, k))
            self.oracle += 2 * m * 4
        self.y_offset = 128 + max(k for _, k in shapes) * _TOKENS * 4 + 256
        used.append(self.y_offset + max(m for m, _ in shapes) * _TOKENS * 4 + 128)
        self.capacities = [(size + _PAGE - 1) // _PAGE * _PAGE for size in used]


_LAYOUTS = {"projection": _Layout(_INVENTORY[:1]), "inventory": _Layout(_INVENTORY)}


def _sync_costs(records, capacities, calls, *, stale=False):
    """Whole-FD brackets: publish each W, then publish X and acquire Y per call."""
    reason = "MissingCoherence"
    io = len(capacities) - 1
    cold_count = 2 * io
    warm_end = cold_count + 4 * calls
    _require(len(_array(records, reason)) == warm_end + (2 if stale else 0), reason)
    cold = warm = 0
    for pos, event in enumerate(records):
        _record(event, reason, {"id", "flags", "rc", "bytes", "ns"})
        if pos < cold_count:
            index, flags = pos // 2, (3, 7)[pos % 2]
            cold += _uint(event["ns"])
        else:
            index = io
            flags = (3, 7, 1, 5)[(pos - cold_count) % 4] if pos < warm_end else (1, 5)[pos - warm_end]
            warm += _uint(event["ns"])
        _expect(event, {"id": index + 1, "flags": flags, "rc": 0, "bytes": capacities[index]}, reason)
    return _checked(cold), _checked(warm)


def _trial_evidence(trial, detail, cmd, budget):
    scope = trial["scope"]
    layout = _LAYOUTS[scope]
    caps = layout.capacities
    count = len(layout.placements)
    session = _record(trial["session"], "MeasuredSchema", _SESSION | {"mapped_budget_bytes"})
    _require(session["iova_bytes"] is None, "UnavailableMetric")
    _expect(session, {"mapped_budget_bytes": budget, "max_mappings": 8, "max_map_bytes": _SEGMENT_LIMIT,
                      "persistent": True, "device_id": 75}, "CapacityMismatch")
    route = _record(trial["route"], "UntraceableRoute", {"requested", "selected", "reported", "status", "reason"})
    _require(route["requested"] == "mapped", "UntraceableRoute")
    denied = route["status"] != "ok"
    if denied:
        _require(route["reason"] == "InsufficientCapacity", "UntraceableRoute")
        _require(scope == "inventory" and sum(caps) > budget, "FalseLimitation")
        _require(route["selected"] is None and route["reported"] is None, "ForcedFallback")
        _record(trial, "FailureMasked", _TRIAL)
        _require(trial["mappings"] == trial["weights"] == trial["calls"] == [], "FailureMasked")
    else:
        _require(sum(caps) <= budget, "CapacityMismatch")
        _record(trial, "MeasuredSchema", _EXECUTED | {"maximum_sampled_pss_bytes", "derived_vtcm_reservation_bytes"})
        _require(trial["peak_pss_bytes"] is None and trial["vtcm_scratch_peak_bytes"] is None, "UnavailableMetric")
        maps = _array(trial["mappings"], "CapacityMismatch")
        _require(len(maps) == len(caps), "CapacityMismatch")
        for i, mapping in enumerate(maps):
            _record(mapping, "MeasuredSchema", _MAPPING | {"dsp_relative_bytes"})
            _require(mapping["iova"] is None, "UnavailableMetric")
            _expect(mapping, {"capacity": caps[i]}, "CapacityMismatch")
            _expect(mapping, {"handle": i + 1, "alignment": 128,
                              "arena": "activation" if i == len(caps) - 1 else "weight"}, "InvalidMapping")
        _require(any(_same(m["dsp_relative_bytes"], 0) for m in maps), "InvalidMapping")
    _require(cmd["failure"] == route["reason"] and cmd["missing_export"] is False, "RouteMismatch")

    fields = {"model", "pss_samples", "rss_high_water_samples", "pack", "clocks", "dma_buf_sync", "project_rpc_ns"}
    if not denied:
        fields.add("oracle_bytes")
    _record(detail, "MissingDiagnostics", fields)
    model = _record(detail["model"], "CapacityMismatch",
                    {"bytes", "sha256", "count", "load_ns", "source", "mapped_bytes", "capacities"})
    _expect(model, {"sha256": _MODEL["model_sha256"], "bytes": _MODEL["model_bytes"]}, "ModelMismatch")
    _expect(model, {"count": count}, "InventoryMismatch")
    _expect(model, {"capacities": caps, "mapped_bytes": sum(caps)}, "CapacityMismatch")
    _uint(model["source"])
    loaded = _uint(session["generation"]) + _uint(model["load_ns"])
    _require(loaded <= cmd["after"]["at_ns"], "RawInterval")
    samples = 1 if denied else 4
    pss = _array(detail["pss_samples"], "MissingMemory")
    rss = _array(detail["rss_high_water_samples"], "MissingMemory")
    _require(len(pss) == len(rss) == samples, "MissingMemory")
    for i in range(samples):
        _uint(pss[i], positive=True)
        _uint(rss[i], positive=True)
        _require(not i or rss[i - 1] <= rss[i], "MissingMemory")
    if denied:
        _require(all(detail[k] == [] for k in ("pack", "clocks", "dma_buf_sync", "project_rpc_ns")), "FailureMasked")
        return
    _expect(trial, {"maximum_sampled_pss_bytes": max(pss)}, "SummaryMismatch")
    _expect(detail, {"oracle_bytes": layout.oracle}, "DecodeUnavailable")
    reserve = _uint(trial["derived_vtcm_reservation_bytes"])
    _require(layout.scratch <= reserve < layout.scratch + 2048
             and reserve <= _uint(trial["vtcm_granted_bytes"]) <= 8 << 20, "ScratchExhausted")
    pack = _array(detail["pack"], "InventoryMismatch")
    _require(len(pack) == count, "InventoryMismatch")
    for i, row in enumerate(pack):
        _record(row, "InventoryMismatch", {"tensor", "name_id", "pack_and_oracle_ns"})
        _expect(row, {"name_id": i + 1, "tensor": TENSORS[i]}, "InventoryMismatch")
        _uint(row["pack_and_oracle_ns"])
    times = _array(detail["project_rpc_ns"], "MissingDiagnostics")
    clocks = _array(detail["clocks"], "MissingDiagnostics")
    _require(len(times) == len(clocks) == 2 * count, "MissingDiagnostics")
    for ns, clock in zip(times, clocks):
        _uint(ns, positive=True)
        _record(clock, "MissingDiagnostics", {"power_get_rc", "hz", "dcvs"})
        if _uint(clock["power_get_rc"], 32):
            _require(clock["hz"] is None and clock["dcvs"] is None, "UnavailableMetric")
        else:
            _uint(clock["hz"], 32, positive=True)
            _uint(clock["dcvs"], 1)


def _execution_evidence(trial, detail, cmd):
    # Called after common range, binding, readback and invocation validation.
    layout = _LAYOUTS[trial["scope"]]
    _require(trial["cold"]["mode"] == "direct", "UnexpectedWeightCopy")
    _require(trial["session"]["generation"] + detail["model"]["load_ns"] <= trial["cold"]["start"]
             and trial["warm"]["end"] <= cmd["after"]["at_ns"], "RawInterval")
    for weight, placement in zip(trial["weights"], layout.placements, strict=True):
        view = weight["view"]
        _require((view["mapping"], view["offset"]) == placement, "BindingMismatch")
        _require(weight["publish"]["ns"] % 1000 == 0 and weight["publish"]["ns"] < (1 << 32) * 1000,
                 "CounterRange")
    for call, rpc in zip(trial["calls"], detail["project_rpc_ns"], strict=True):
        _require(call["input"]["offset"] == 128 and call["result"]["offset"] == layout.y_offset, "BindingMismatch")
        cache = call["cache"]
        _require(cache["w"]["bytes"] == cache["w"]["ns"] == 0, "MissingCoherence")
        x, y = cache["x"]["ns"], cache["y"]["ns"]
        _require(x % 1000 == y % 1000 == 0 and max(x, y) < (1 << 32) * 1000, "CounterRange")
        _require(x + y <= rpc, "WarmCost")


def _control_evidence(mode, record, detail, until):
    generation = record["generation"]
    echo = mode in ("echo", "bad_unmap")
    events = _array(record.get("events"), "MissingControl")
    for event in events:
        _record(event, "MissingControl")
        op = event.get("op")
        if "rc" in event:
            forced = (event.get("id") == 2 and
                      ((mode == "bad_map" and op == "map") or (mode == "bad_unmap" and op == "unmap")))
            rc = _uint(event["rc"], 31, reason="FailureMasked")
            _require((rc != 0) == forced, "FailureMasked")
        if op == "allocate":
            short = mode == "short_alloc" and event.get("id") == 2
            _expect(event, {"requested": 2 * _PAGE if short else _PAGE, "granted": _PAGE}, "FailureMasked")
        elif op == "map" and event.get("rc") == 0:
            _require(event.get("handle") == event.get("id"), "InvalidMapping")
        elif op == "reset":
            raise ValueError("Quarantined")

    _record(detail, "MissingDiagnostics", {"dma_buf_sync", "stale_denials"})
    _sync_costs(detail["dma_buf_sync"], (_PAGE, _PAGE), 2 if echo else 0, stale=echo)
    stale = _array(detail["stale_denials"], "MissingControl")
    _require(len(stale) == (2 if echo else 0), "MissingControl")
    last = generation
    for i, row in enumerate(stale):
        check_rpc(row, 5, generation - 1 if i == 0 else generation, 2, status=4,
                  weight=1, activation=2, seq=1, slot_generation=2 - i, x_offset=128, y_offset=256)
        _require(last <= row["submit"] < row["returned"] <= until, "StaleGeneration")
        last = row["returned"]


def _control_outcome(mode, record, result):
    echo = mode in ("echo", "bad_unmap")
    retained = mode == "bad_unmap"
    _require(result["reason"] == DENIALS.get(mode) and result["completed"] == (2 if echo else 0), "FailureMasked")
    _require(result["quarantined"] == ([2] if retained else []) and result["retained_bytes"] == (_PAGE if retained else 0)
             and result["releases"] == (1 if retained else 2), "IncompleteCleanup")
    events = record["events"]
    order = [(e["op"], e["id"]) for e in events if "id" in e]
    expected = [("allocate", 1), ("map", 1), ("seal", 1), ("allocate", 2)]
    if mode != "short_alloc":
        expected.append(("map", 2))
    if echo:
        expected.extend((("produce", 2), ("produce", 2), ("unmap", 2)))
        challenges = [(e["slot_generation"], e["value"]) for e in events if e["op"] == "produce"]
        _require(challenges == [(1, "11335577"), (2, "22446688")], "DataCorruption")
    if not retained:
        expected.append(("release", 2))
    expected.extend((("unmap", 1), ("release", 1)))
    _require(order == expected, "IncompleteCleanup")


def portable_projection(mapping, controls):
    """Derive, never trust, the substitutions allowed by the synthetic model."""
    projected = dict(mapping, kind="synthetic", trials=[])
    for t in mapping["trials"]:
        session = t["session"].copy()
        session["iova_bytes"] = session.pop("mapped_budget_bytes")
        if session["device_id"] is None:
            session["device_id"] = 75  # Synthetic target, not a measured reply.
        maps = [m.copy() for m in t["mappings"]]
        for m in maps:
            m["iova"] = m.pop("dsp_relative_bytes")
        trial = dict(t, session=session, mappings=maps)
        if trial["route"]["status"] == "ok":
            trial["peak_pss_bytes"] = trial.pop("maximum_sampled_pss_bytes")
            trial["vtcm_scratch_peak_bytes"] = trial.pop("derived_vtcm_reservation_bytes")
        projected["trials"].append(trial)
    normalized = {}
    for mode, record in controls.items():
        events = [dict(e, rc=-5) if e.get("rc") else e for e in record["events"]]
        normalized[mode] = dict(record, events=events)
    return {"kind": "synthetic", "promoted": False, "mapping": projected, "ownership": normalized}


def measured_summary(mapping, diagnostics):
    summary = {}
    for item in mapping["trials"]:
        scope, route = item["scope"], item["route"]
        if route["status"] != "ok":
            summary[scope] = {"route": route}
            continue
        detail = diagnostics[scope]
        weights, calls = item["weights"], item["calls"]
        caps = _LAYOUTS[scope].capacities
        cold_sync, warm_sync = _sync_costs(detail["dma_buf_sync"], caps, len(calls))
        summary[scope] = dict(route=route, tensors=len(weights), mapped_segments=len(item["mappings"]),
            mapped_bytes=sum(m["capacity"] for m in item["mappings"]), packed_w_bytes=sum(w["view"]["extent"] for w in weights),
            cold_ns=item["cold"]["end"] - item["cold"]["start"], map_and_bind_ns=sum(m["map_ns"] for m in item["mappings"]),
            pack_and_oracle_ns=_checked(sum(p["pack_and_oracle_ns"] for p in detail["pack"])), cold_host_sync_ns=cold_sync,
            cold_dsp_invalidate_ns=sum(w["publish"]["ns"] for w in weights),
            cold_packed_w_copy_bytes=sum(c["bytes"] for w in weights for c in w["copies"]),
            warm_calls=len(calls), warm_ns=item["warm"]["end"] - item["warm"]["start"],
            warm_rpc_ns=_checked(sum(detail["project_rpc_ns"])),
            warm_application_packed_w_copy_bytes=sum(c["bytes"] for call in calls for c in call["copies"]),
            warm_stub_input_bytes=sum(sum(c["stub"]["input_bytes"]) for c in calls),
            warm_host_sync_ns=warm_sync, warm_dsp_cache_ns=sum(d["ns"] for c in calls for d in c["cache"].values()),
            warm_logical_w_staging_bytes=sum(c["staged_w_bytes"] for c in calls),
            vtcm_granted_bytes=item["vtcm_granted_bytes"], derived_vtcm_reservation_bytes=item["derived_vtcm_reservation_bytes"],
            maximum_sampled_pss_bytes=max(detail["pss_samples"]), rss_high_water_bytes=detail["rss_high_water_samples"][-1],
            continuous_peak_pss_bytes=None, kernel_smmu_iovas=None, driver_capacity_bytes=None, physical_dram_bytes=None)
    return summary


def _check_summary(observed, expected):
    _record(observed, "SummaryMismatch", expected.keys())
    for scope, totals in expected.items():
        denied = totals["route"]["status"] != "ok"
        row = _record(observed[scope], "FailureMasked" if denied else "SummaryMismatch", totals.keys())
        _require(_identical(row["route"], totals["route"]), "RouteMismatch")
        if denied:
            continue
        for name, value in totals.items():
            if name == "route":
                continue
            if value is None:
                _require(row[name] is None, "UnavailableMetric")
                continue
            actual = _uint(row[name])
            if name == "warm_application_packed_w_copy_bytes":
                _require(not actual, "WarmWeightCopy")
            if name == "cold_packed_w_copy_bytes":
                _require(not actual, "UnexpectedWeightCopy")
            _require(actual == value, "SummaryMismatch")
        cold = sum(totals[k] for k in ("map_and_bind_ns", "pack_and_oracle_ns", "cold_host_sync_ns", "cold_dsp_invalidate_ns"))
        _require(_checked(cold) <= totals["cold_ns"], "ColdCost")
        # DSP cache operations are nested in the RPC, not additional host time.
        _require(_checked(totals["warm_rpc_ns"] + totals["warm_host_sync_ns"]) <= totals["warm_ns"], "WarmCost")


def validate_measured_candidate(candidate: dict) -> dict:
    """Validate v1 observations and accounting, not device authenticity or promotion."""
    _record(candidate, "MeasuredSchema")
    _expect(candidate, {"schema": "h5.2b.candidate.v1", "kind": "measured"}, "MeasuredSchema")
    _require(candidate.get("promoted") is False, "PromotionForbidden")
    meta = _record(candidate.get("provenance"), _PROVENANCE, _META)
    check_provenance(meta)
    _record(meta["commands"], _PROVENANCE, set(_MODES))
    limits = _record(candidate.get("limitations"), "MissingLimitations",
                     {"gate", "work", "memory", "copies", "timing", "ownership", "fallback", "unavailable"})
    _require(all(map(_text, limits.values())) and not limits["gate"].upper().startswith("BLOCKED"), "MissingLimitations")
    diagnostics = _record(candidate.get("diagnostics"), "MissingDiagnostics", set(_MODES))
    controls = _record(candidate.get("ownership"), "MissingControl", set(CONTROLS))
    mapping = _record(candidate.get("mapping"), "MeasuredSchema")
    _expect(mapping, {"kind": "measured"}, "MeasuredSchema")
    _require(mapping.get("promoted") is False, "PromotionForbidden")
    trials = _array(mapping.get("trials"), "MissingControl")
    _require(len(trials) == 2, "MissingControl")
    previous = 0
    for scope, trial in zip(_SCOPES, trials):
        _require(_TRIAL <= _record(trial, "MeasuredSchema").keys() and trial["scope"] == scope, "MissingControl")
        session = _record(trial["session"], "MeasuredSchema")
        previous = _command(meta, scope, session.get("generation"), previous)
        _trial_evidence(trial, diagnostics[scope], meta["commands"][scope], meta["budget_bytes"])
    for mode in CONTROLS:
        record = _record(controls[mode], "MissingControl")
        previous = _command(meta, mode, record.get("generation"), previous)
        _control_evidence(mode, record, diagnostics[mode], previous)

    # Validate common ledger invariants on a projection freshly derived from
    # the measured fields. No submitted synthetic value enters this replay.
    projected = portable_projection(mapping, controls)
    arithmetic = validate_mapping(projected["mapping"])
    for trial in trials:
        if trial["route"]["status"] == "ok":
            scope = trial["scope"]
            _execution_evidence(trial, diagnostics[scope], meta["commands"][scope])
    if trials[1]["weights"]:
        _require(trials[0]["weights"][0]["samples"] == trials[1]["weights"][0]["samples"], "ReadbackMismatch")
    ownership = {}
    for mode, record in projected["ownership"].items():
        result = validate_ownership(record)
        _control_outcome(mode, record, result)
        ownership[mode] = result
    summary = measured_summary(mapping, diagnostics)
    _check_summary(candidate.get("measured_summary"), summary)

    supplied = _record(candidate.get("portable_projection"), "ProjectionMismatch")
    ledger = _record(supplied.get("mapping"), "ProjectionMismatch")
    _require(supplied.get("promoted") is False and ledger.get("promoted") is False, "PromotionForbidden")
    scope = supplied.get("scope")
    _require(_text(scope) and "synthetic" in scope.lower(), "ProjectionMismatch")
    projected["scope"] = scope
    _require(_identical(supplied, projected), "ProjectionMismatch")
    _record(candidate, "MeasuredSchema", {"schema", "kind", "promoted", "provenance", "mapping", "ownership",
                                          "diagnostics", "measured_summary", "portable_projection", "limitations"})
    return {"measured_schema": "PASS", "promoted": False, "measured_summary": summary,
            "portable_projection": {"mapping": arithmetic, "ownership": ownership}}


def validate_measured_capture(capture_dir: Path) -> dict:
    """Verify a sealed directory, replaying only the recorded transport files."""
    # The runner owns the raw codec and imports this module for the ledger.
    if __package__:
        from . import h5_mapping_runner as runner, h5_timer_runner as capture
    else:
        import h5_mapping_runner as runner
        import h5_timer_runner as capture

    def load(name, reason):
        try:
            return capture.load(capture_dir / name)
        except (OSError, ValueError) as error:
            raise ValueError(reason) from error

    _require(capture_dir.is_dir(), "CaptureIncomplete")
    files = {path.name: path for path in capture_dir.iterdir()}
    seal = {"metadata.json", "manifest.json", "manifest.sha256"}
    expected = seal | {"candidate.json", "analysis.json"} | {mode + ext for mode in _MODES for ext in (".out", ".err")}
    _require(seal <= files.keys(), "CaptureIncomplete")
    _require(files.keys() <= expected and all(not p.is_symlink() and p.is_file() for p in files.values()), "ManifestMismatch")
    digest = capture.digest(files["manifest.json"])
    _require(files["manifest.sha256"].read_bytes() == (digest + "\n").encode()
             and _identical(capture.manifest(capture_dir), load("manifest.json", "ManifestMismatch")), "ManifestMismatch")
    meta = _record(load("metadata.json", "ProvenanceMismatch"), "ProvenanceMismatch")
    if "blocked" in meta:
        check_provenance(meta)
        blocked = _record(meta["blocked"], _PROVENANCE, {"mode", "reason", "driver_capacity_bytes"})
        mode = blocked["mode"]
        _require(mode in _MODES and blocked["driver_capacity_bytes"] is None and _text(blocked["reason"]), _PROVENANCE)
        cmd = _record(_record(meta["commands"], _PROVENANCE).get(mode), _PROVENANCE)
        _require(cmd.get("timed_out") is True or (type(cmd.get("exit")) is int and cmd["exit"] != 0), _PROVENANCE)
        raise ValueError(f"{mode}: {blocked['reason']}; driver capacity unknown, no fallback")
    _require(files.keys() == expected, "CaptureIncomplete")
    candidate = _record(load("candidate.json", "MeasuredSchema"), "MeasuredSchema")
    _require(_identical(candidate.get("provenance"), meta), "ProvenanceMismatch")
    report = validate_measured_candidate(candidate)
    try:
        # Narrative annotations are checked above, not inferred from RPCs.
        rebuilt = runner.candidate(capture_dir, meta, limitations=candidate["limitations"],
                                   scope=candidate["portable_projection"]["scope"])
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, StopIteration, OverflowError) as error:
        raise ValueError("ReplayMismatch") from error
    _require(_identical(rebuilt, candidate), "ReplayMismatch")
    analysis = _record(load("analysis.json", "AnalysisMismatch"), "AnalysisMismatch")
    _require(analysis.get("measured_schema") == "PASS", "MeasuredSchemaBlocked")
    _require(analysis.get("promoted") is False, "PromotionForbidden")
    _require(_identical(report, analysis), "AnalysisMismatch")
    return report

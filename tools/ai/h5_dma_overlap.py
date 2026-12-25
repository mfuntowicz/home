"""Offline H5.2E controls. Synthetic timing and transfers never authorize a DMA route."""

import hashlib
import random
import re
import struct
from dataclasses import dataclass
from functools import lru_cache
from typing import Optional

if __package__:
    from .h5_mapping import (_LAYOUTS, _array, _disjoint, _expect, _identical, _record, _require,
                             _same, _text, _u32, _uint, _w8)
    from .h5_session import _provenance
else:
    from h5_mapping import (_LAYOUTS, _array, _disjoint, _expect, _identical, _record, _require,
                            _same, _text, _u32, _uint, _w8)
    from h5_session import _provenance


__all__ = ["validate_plan_case", "validate_scheduler_trace", "validate_overlap_evidence"]

_SYNC = "graph-sync-fp32"
_SINGLE = "graph-dma-single-fp32"
_PING = "graph-dma-ping-pong-fp32"
_CLOCK = "HAP_perf_get_time_us"
_ALIGN = 2048
_K, _N = 2048, 256
_CODES, _SLAB, _ = _w8(32, _K)


def _envelope(record, schema, fields):
    _record(record, "EvidenceMismatch")
    _require(record.get("kind") == "synthetic", "MissingBoardTraffic")
    _require(record.get("promoted") is False, "PromotionForbidden")
    _require(record.get("schema") == "h5.2e." + schema + ".v1", "EvidenceMismatch")
    _record(record, "EvidenceMismatch", fields | {"kind", "promoted", "schema"})
    if "dropped_events" in fields:
        _require(_same(record["dropped_events"], 0), "DroppedEvents")


def _span(pair, reason):
    _require(len(_array(pair, reason)) == 2, reason)
    start, size = _u32(pair[0]), _u32(pair[1], positive=True)
    return start, _u32(start + size)


def _layout(plan, banks, worker_bytes):
    # The prefix protects the first transfer. Slab slack holds its trailing
    # guard and, for adjacent banks, the next transfer's leading guard.
    packs = (plan["tokens"] + 63) // 64
    sizes = {"bias": _ALIGN, "pack_tmp": 4 * _K * 4, "guard_prefix": _ALIGN}
    for i in range(banks):
        sizes[f"weight{i}"] = _CODES
        sizes[f"scales{i}"] = _SLAB - _CODES
        sizes[f"padding{i}"] = -_SLAB % _ALIGN
    sizes.update(accumulators=4 * 8192, x_packs=packs * (64 * _K + _ALIGN), workers=worker_bytes)
    if plan["pv_stress"]:
        for role, size in (("probability", 32 * 32 * 4), ("value", 32 * 4 * 128 * 4), ("mask", 32 * 4)):
            for i in range(2):
                sizes[f"{role}{i}"] = size

    regions = _record(plan["regions"], "ScratchAccounting", sizes.keys())
    _disjoint([_span(pair, "ScratchAccounting") for pair in regions.values()])
    cursor = 0
    for name, size in sizes.items():
        offset, length = regions[name]
        _require(offset % 128 == 0, "Misaligned")
        _require(offset == cursor and length == size, "ScratchAccounting")
        cursor = _u32(cursor + size)
    return cursor


def _acquisition(grant, seen, requested, required):
    _record(grant, "MissingGrant", {"grant_id", "granted_bytes", "base_mod_2048", "fragments", "revoked", "binding"})
    cookie = _uint(grant["grant_id"], positive=True, reason="MissingGrant")
    _require(cookie not in seen, "StaleScratch")
    seen.add(cookie)
    actual = _u32(grant["granted_bytes"], positive=True)
    _require(actual <= requested, "ResourceLimit")
    _require(grant["revoked"] is False, "GrantRevoked")
    residue = _uint(grant["base_mod_2048"], 11, reason="InvalidGrant")
    fragments = sorted(_span(pair, "InvalidGrant") for pair in _array(grant["fragments"], "InvalidGrant"))
    total = previous = 0
    for start, end in fragments:
        _require(start >= previous, "InvalidGrant")
        total = _u32(total + end - start)
        previous = end
    _require(total == actual, "InvalidGrant")

    binding = _record(grant["binding"], "MissingBinding", {"grant_id", "offset", "span_bytes"})
    _require(_same(binding["grant_id"], cookie), "StaleScratch")
    _require(_u32(binding["span_bytes"]) == required, "ScratchAccounting")
    origin = _u32(binding["offset"])
    limit = _u32(origin + required)
    _require((origin + residue) % _ALIGN == 0, "Misaligned")
    # A bad placement is not evidence that the acquisition was infeasible.
    _require(any(lo + (-(lo + residue) % _ALIGN) + required <= hi for lo, hi in fragments), "ScratchExhausted")
    _require(any(lo <= origin and limit <= hi for lo, hi in fragments), "InvalidGrant")
    return actual, origin


def validate_plan_case(record):
    """Reconstruct the guarded layout, then check every acquisition independently."""
    _envelope(record, "plan", {"variant", "tokens", "k", "workers", "worker_bytes", "pv_stress", "max_scratch",
                                "requested_bytes", "regions", "acquisitions"})
    _require(record["variant"] in (_SYNC, _SINGLE, _PING), "RouteMismatch")
    banks = 2 if record["variant"] == _PING else 1
    _require(_same(record["k"], _K) and 128 <= _uint(record["tokens"], 32, reason="InvalidScratch") <= 512,
             "InvalidScratch")
    _require(type(record["pv_stress"]) is bool and (not record["pv_stress"] or banks == 2), "InvalidScratch")
    workers = _uint(record["workers"], 32, positive=True, reason="InvalidScratch")
    per_worker = _uint(record["worker_bytes"], 32, positive=True, reason="InvalidScratch")
    worker_bytes = _u32(workers * per_worker)
    required = _layout(record, banks, worker_bytes)
    requested = _u32(record["requested_bytes"], positive=True)
    _require(requested <= _u32(record["max_scratch"]) <= 8 << 20, "ResourceLimit")
    _require(_array(record["acquisitions"], "MissingGrant"), "MissingGrant")
    seen, offsets, sizes = set(), [], []
    for grant in record["acquisitions"]:
        actual, origin = _acquisition(grant, seen, requested, required)
        offsets.append(origin)
        sizes.append(actual)
    pv = 2 if record["pv_stress"] else 0
    return dict(required_bytes=required, binding_offsets=offsets, granted_bytes=sizes, weight_slots=banks,
                probability_slots=pv, value_slots=pv, mask_bytes=pv * 32 * 4, worker_scratch_bytes=worker_bytes)


# Abstract producers can finish in either order. The v75 diagnostic timeline
# below is stricter: exactly one DMA descriptor may be pending on that channel.
_TICKET = ("epoch", "request_id", "generation", "grant_id")
_WORK = {"op", "at_us", "fence", "slot", "slot_generation", "tile", *_TICKET}
_DONE = _WORK | {"rc", "observed"}
_EVENTS = {
    "fill": _WORK | {"word"}, "read": _WORK, "store": _WORK,
    "fill_done": _DONE, "read_done": _DONE, "store_done": _DONE,
    "bind": {"op", "at_us", "grant_id"}, "deny": {"op", "at_us", "reason"},
    "cancel": {"op", "at_us", "cancel_token"}, "revoke": {"op", "at_us", "grant_id"},
    "drain": {"op", "at_us", "rc"}, "release": {"op", "at_us", "rc", "grant_id"},
    "resolve": {"op", "at_us", "status", "published"},
}


@dataclass
class _Slot:
    generation: int = 0
    tile: int = 0
    word: Optional[str] = None
    readers: int = 0
    stores: int = 0


class _Bank:
    def __init__(self, count, ticket):
        self.slots = [_Slot() for _ in range(count)]
        self.ticket = ticket
        self.pending = {}
        self.completed = set()
        self.fills = []
        self.readers = self.stores = 0

    def issue(self, e):
        _expect(e, self.ticket, "StaleGeneration")
        fence = _uint(e["fence"], positive=True, reason="InvalidFence")
        _require(fence not in self.pending and fence not in self.completed, "DuplicateFence")
        index = _u32(e["slot"])
        _require(index < len(self.slots), "InvalidSlot")
        slot = self.slots[index]
        generation = _uint(e["slot_generation"], positive=True, reason="StaleGeneration")
        tile = _u32(e["tile"])
        if e["op"] == "fill":
            # Interlock on submission, not when the new producer eventually lands.
            _require(not slot.generation or slot.word is not None, "PendingFill")
            _require(not slot.readers, "PendingReader")
            _require(not slot.stores, "PendingStore")
            _require(generation == slot.generation + 1, "StaleGeneration")
            _require(_text(e["word"]) and re.fullmatch("[0-9a-f]{8}", e["word"]), "DataCorruption")
            slot.generation, slot.tile, slot.word = generation, tile, None
        else:
            _require(slot.word is not None, "UnfencedRead")
            _require(generation == slot.generation and tile == slot.tile, "StaleGeneration")
            if e["op"] == "read":
                slot.readers += 1
            else:
                slot.stores += 1
        self.pending[fence] = e

    def complete(self, e):
        fence = _uint(e["fence"], positive=True, reason="StaleCompletion")
        _require(fence not in self.completed, "DuplicateCompletion")
        issued = self.pending.get(fence)
        _require(issued is not None and e["op"] == issued["op"] + "_done", "StaleCompletion")
        for key in (*_TICKET, "slot", "slot_generation", "tile"):
            _require(_same(e[key], issued[key]), "StaleCompletion")
        _require(_same(e["rc"], 0), "FenceFailed")
        slot = self.slots[e["slot"]]
        if issued["op"] == "fill":
            slot.word = issued["word"]
            self.fills.append(fence)
        elif issued["op"] == "read":
            slot.readers -= 1
            self.readers += 1
        else:
            slot.stores -= 1
            self.stores += 1
        _require(e["observed"] == slot.word, "DataCorruption")
        del self.pending[fence]
        self.completed.add(fence)


def validate_scheduler_trace(record):
    """Replay one request through preflight, work, stop, drain, release and resolution."""
    _envelope(record, "scheduler", {"dropped_events", "epoch", "request_id", "generation", "cancel_token", "clock",
                                     "release_bound_us", "plan", "role", "events"})
    _require(record["clock"] == _CLOCK, "ClockSource")
    _require(_same(record["release_bound_us"], 100), "ReleaseDeadline")
    for key in ("epoch", "request_id", "generation", "cancel_token"):
        _uint(record[key], positive=True, reason="RequestMismatch")
    role, plan = record["role"], record["plan"]
    _require(role in ("weight", "probability", "value"), "InvalidSlot")
    events = _array(record["events"], "MissingResolution")
    _require(events, "MissingResolution")
    first = _record(events[0], "InvalidEvent")
    try:
        layout = validate_plan_case(plan)
    except ValueError as error:
        if str(error) != "ScratchExhausted" or first.get("op") != "deny":
            raise
        count = 0
    else:
        _require(first.get("op") != "deny", "DenialMismatch")
        count = layout[role + "_slots"]
        _require(count, "InvalidSlot")
    _require(len(plan["acquisitions"]) == 1, "InvalidGrant")
    grant = plan["acquisitions"][0]["grant_id"]
    bank = _Bank(count, dict(epoch=record["epoch"], request_id=record["request_id"],
                             generation=record["generation"], grant_id=grant))
    phase, status = "preflight", "ok"
    previous, revoked, wait = -1, None, None
    for e in events:
        op = _record(e, "InvalidEvent").get("op")
        _require(_text(op) and op in _EVENTS, "InvalidEvent")
        _record(e, "InvalidEvent", _EVENTS[op])
        now = _uint(e["at_us"], reason="TimelineOrder")
        _require(now > previous, "TimelineOrder")
        previous = now
        _require(phase != "resolved", "DuplicateResolution")
        if phase == "denied":
            _require(op == "release", "AfterFailure")
        if op == "deny":
            _require(phase == "preflight" and not count and e["reason"] == "ScratchExhausted", "DenialMismatch")
            phase, status = "denied", e["reason"]
        elif op == "bind":
            _require(phase == "preflight" and _same(e["grant_id"], grant), "StaleScratch")
            phase = "active"
        elif op in ("fill", "read", "store"):
            _require(phase != "preflight", "MissingBinding")
            _require(phase == "active", "AfterStop")
            bank.issue(e)
        elif op.endswith("_done"):
            _require(phase in ("active", "stopped"), "StaleCompletion")
            bank.complete(e)
        elif op == "cancel":
            _require(phase == "active", "AfterStop")
            _require(_same(e["cancel_token"], record["cancel_token"]), "StaleCancellation")
            phase, status = "stopped", "Cancelled"
        elif op == "revoke":
            _require(phase == "active", "AfterStop")
            _require(_same(e["grant_id"], grant), "StaleScratch")
            phase, status, revoked = "stopped", "GrantRevoked", now
        elif op == "drain":
            _require(phase in ("active", "stopped") and not bank.pending, "DrainRequired")
            _require(_same(e["rc"], 0), "ResourceFailure")
            phase = "drained"
        elif op == "release":
            _require(phase in ("drained", "denied"), "DrainRequired")
            _require(_same(e["grant_id"], grant), "StaleScratch")
            _require(_same(e["rc"], 0), "ResourceFailure")
            if revoked is not None:
                wait = now - revoked
                _require(wait <= record["release_bound_us"], "ReleaseDeadline")
            phase = "released"
        else:  # resolve
            _require(phase == "released", "DrainRequired")
            _require(status == "ok" or e["published"] is False, "PublicationAfterStop")
            _require(status != "ok" or bank.readers, "UnfencedRead")
            _expect(e, {"status": status, "published": status == "ok"}, "ResolutionMismatch")
            phase = "resolved"
    _require(phase == "resolved", "MissingResolution")
    return dict(status=status, published=status == "ok", fills=len(bank.fills), completed_fill_fences=bank.fills,
                reader_fences=bank.readers, store_fences=bank.stores, slot_generations=[s.generation for s in bank.slots],
                dma_submissions=0 if plan["variant"] == _SYNC else len(bank.fills), release_wait_us=wait, retained_slots=0)


_API = "v75.dmstart.dmwait.1d"
_PROOF = {"session_gate": "H5.2C.GREEN", "dma_gate": "A2.DMA.GREEN", "dma_method": "0x08020200", "kernel": "DMA1",
          "arch": 75, "api": _API, "scope": "guarded_round_trip"}
_SCOPE = {"tensor": 17, "m": 7680, "k": _K, "n": _N, "first_slab": 0, "slabs": 3, "output": "fp32",
          "packing_revision": 1, "transform": 0}
_MAPPING, _SOURCE = _LAYOUTS["inventory"].placements[_SCOPE["tensor"] - 1]
_UNKNOWN = {"board_overlap_us", "hmx_utilization", "dma_utilization", "driver_dma_bytes", "physical_dram_bytes",
            "vtcm_scratch_peak_bytes"}
_VARIANTS = {"sync": _SYNC, "single": _SINGLE, "ping": _PING, "serialized": _PING}
_REDUCTION = "ascending-k32"
_TIMES = ("issued_us", "transfer_begin_us", "transfer_end_us", "transfer_fence_us", "read_begin_us", "reader_fence_us",
          "store_fence_us")
_STAGE = {*_TIMES, "slot", "slot_generation", "mapping", "mapping_generation", "src_offset", "dst_offset", "bytes",
          "fence_id", "source_sha256", "staged_sha256", "after_sha256", "prefix", "suffix", "descriptor"}
_GUARDS = {"prefix": "a5" * 128, "suffix": "5a" * 128}


@lru_cache(maxsize=1)
def _challenge():
    # Independent byte oracle for the first three M32 slabs. Constant W and X
    # rows make each signed dot exact; the output is token-major, not slab-major.
    codes = (1, -2, 3)
    weights = []
    for code in codes:
        digest = hashlib.sha256(bytes([code & 255]) * _CODES)
        digest.update(struct.pack("<f", 1.0) * 32)
        digest.update(struct.pack("<i", code * _K) * 32)
        weights.append(digest.hexdigest())
    x, y = hashlib.sha256(), hashlib.sha256()
    for t in range(_N):
        value = 127 * (t + 1)
        x.update(struct.pack("<f", value) * _K)
        for code in codes:
            y.update(struct.pack("<f", code * value * _K) * 32)
    return x.hexdigest(), y.hexdigest(), tuple(weights)


def _descriptor(desc, length):
    _record(desc, "DescriptorMismatch", {"submitted", "completed", "dmwait"})
    submitted = _u32(desc["submitted"])
    _require(submitted == 0x30000000 | length, "DescriptorMismatch")
    completed = _u32(desc["completed"])
    _require(_same(desc["dmwait"], 0) and completed & 0x80000000, "FenceFailed")
    _require(completed & 0x00ffffff == 0, "IncompleteDma")
    _require(completed == 0xb0000000, "DescriptorMismatch")


def _transfer(stage, index, digest, plan):
    _require(_GUARDS.keys() <= _record(stage, "MissingTimeline").keys(), "MissingGuard")
    _record(stage, "MissingTimeline", _STAGE)
    _expect(stage, _GUARDS, "GuardChanged")
    _expect(stage, {"mapping_generation": 7}, "StaleGeneration")
    slot = (0, 1, 0)[index] if plan["variant"] == _PING else 0
    _expect(stage, {"slot": slot, "mapping": _MAPPING, "src_offset": _SOURCE + index * _SLAB,
                    "dst_offset": plan["regions"][f"weight{slot}"][0], "bytes": _SLAB}, "TransferRange")
    _require(stage["source_sha256"] == digest, "PayloadMismatch")
    _require(stage["staged_sha256"] == digest, "DataCorruption")
    _require(stage["after_sha256"] == digest, "WeightMutation")
    if plan["variant"] == _SYNC:
        _require(stage["descriptor"] is None, "RouteMismatch")
    else:
        _descriptor(stage["descriptor"], stage["bytes"])


def _timeline(arm, weights):
    line = _record(arm["timeline"], "MissingTimeline", {"clock", "unit", "activity_source", "begin_us", "final_fence_us",
                                                       "stages", "warm_packed_w_copy_bytes", "dma_submissions", "dma_bytes"})
    _require(line["clock"] == _CLOCK, "ClockSource")
    _require(line["unit"] == "us", "ClockUnit")
    _require(line["activity_source"] == "synthetic_intervals", "UnverifiedActivity")
    _require(_same(line["warm_packed_w_copy_bytes"], 0), "WarmWeightCopy")
    stages = _array(line["stages"], "MissingTimeline")
    _require(len(stages) == len(weights), "MissingTimeline")
    begin = _uint(line["begin_us"], reason="TimelineOrder")
    last_dma = last_store = begin
    fences, occupants = set(), {}
    stall = staged = 0
    for index, stage in enumerate(stages):
        _transfer(stage, index, weights[index], arm["plan"])
        fence = _uint(stage["fence_id"], positive=True, reason="InvalidFence")
        _require(fence not in fences, "DuplicateFence")
        fences.add(fence)
        generation, reader, store = occupants.get(stage["slot"], (0, begin, begin))
        _require(_same(stage["slot_generation"], generation + 1), "StaleGeneration")
        issued, start, end, ready, read, done, stored = (_uint(stage[k], reason="TimelineOrder") for k in _TIMES)
        _require(issued >= reader, "PendingReader")
        _require(issued >= store, "PendingStore")
        _require(not arm["serialized"] or issued >= last_store, "ControlNotSerialized")
        _require(last_dma <= issued <= start < end <= ready, "TimelineOrder")
        _require(read >= ready, "UnfencedRead")
        _require(last_store <= read < done <= stored, "TimelineOrder")
        stall += max(0, ready - last_store)
        staged += stage["bytes"]
        occupants[stage["slot"]] = generation + 1, done, stored
        last_dma, last_store = ready, stored
    final = _uint(line["final_fence_us"], reason="TimelineOrder")
    _require(final >= last_store, "DrainRequired")
    sync = arm["variant"] == _SYNC
    dma_bytes = 0 if sync else staged
    _expect(line, {"dma_submissions": 0 if sync else len(fences), "dma_bytes": dma_bytes},
            "RouteMismatch" if sync else "DmaAccounting")
    # Transfer and compute intervals are each disjoint above. Count only
    # intersections with other banks, excluding issue, queue and wait time.
    overlap = sum(max(0, min(a["transfer_end_us"], b["reader_fence_us"]) - max(a["transfer_begin_us"], b["read_begin_us"]))
                  for a in stages for b in stages if a["slot"] != b["slot"])
    return dict(staged=staged, dma_bytes=dma_bytes, overlap=overlap, critical=final - begin, stall=stall)


_SAMPLE = {"seq", "order", "config", "delay_us", "start_ns", "fence_ns", "end_ns", "stall_ns", "queue_ns",
           "reduction_order", "output_sha256", "finite", "status"}


def _statistics(arms, count, seed, reference):
    # Check cardinality before using a supplied count to generate the schedule.
    for arm in arms.values():
        _require(len(_array(arm["samples"], "MissingSamples")) == count, "MissingSamples")
    rng = random.Random(seed)
    half = count // 2
    delays = [500 + step for step in range(-half, half + 1) if step or count % 2]
    rng.shuffle(delays)
    durations = {name: [] for name in arms}
    stalls, queues = dict.fromkeys(arms, 0), dict.fromkeys(arms, 0)
    previous = 0
    for seq, delay in enumerate(delays, 1):
        order = list(_VARIANTS)
        rng.shuffle(order)
        for position, name in enumerate(order):
            row = _record(arms[name]["samples"][seq - 1], "MissingSamples", _SAMPLE)
            number = _uint(row["seq"], positive=True, reason="SequenceGap")
            _require(number >= seq, "DuplicateSequence")
            _require(number == seq, "SequenceGap")
            _require(row["config"] == name, "MixedConfiguration")
            _require(_same(row["order"], position), "UnrandomizedOrder")
            _require(_same(row["delay_us"], delay), "UnrandomizedTiming")
            _require(row["status"] == "ok", "RunFailed")
            _require(row["finite"] is True, "NonFinite")
            _require(row["reduction_order"] == _REDUCTION, "ReductionOrder")
            _require(row["output_sha256"] == reference, "OutputMismatch")
            start = _uint(row["start_ns"], reason="InvalidTiming")
            end = _uint(row["end_ns"], reason="InvalidTiming")
            _require(previous <= start < end, "InvalidTiming")
            _require(start <= _uint(row["fence_ns"], reason="InvalidTiming") <= end, "DrainRequired")
            stall = _uint(row["stall_ns"], reason="InvalidTiming")
            queue = _uint(row["queue_ns"], reason="InvalidTiming")
            _require(max(stall, queue) <= end - start, "InvalidTiming")
            durations[name].append(end - start)
            stalls[name] += stall
            queues[name] += queue
            previous = end

    statistics = {}
    for name, values in durations.items():
        values.sort()
        summary = {f"p{p}_ns": values[(count * p - 1) // 100] for p in (50, 95, 99)}
        summary.update(fixture_tokens_per_s=count * _N * 1_000_000_000 // sum(values),
                       mean_stall_ns=stalls[name] // count, mean_queue_ns=queues[name] // count)
        _require(_identical(arms[name]["reported"], summary), "SummaryMismatch")
        statistics[name] = summary
    return statistics


def _comparison(comparison, seed):
    _record(comparison, "MissingSamples", {"trials", "input_sha256", "reference_sha256", "claims", "arms"})
    count = _uint(comparison["trials"], reason="InsufficientSamples")
    _require(count >= 1000, "InsufficientSamples")
    x, y, weights = _challenge()
    _require(comparison["input_sha256"] == x, "PayloadMismatch")
    _require(comparison["reference_sha256"] == y, "ReferenceMismatch")
    arms = _record(comparison["arms"], "MissingVariant")
    _require("serialized" in arms, "MissingSerializedControl")
    _require(arms.keys() == _VARIANTS.keys(), "MissingVariant")
    lines = {}
    for name, variant in _VARIANTS.items():
        arm = _record(arms[name], "MissingVariant")
        _require("samples" in arm, "MissingSamples")
        _require("timeline" in arm, "MissingTimeline")
        _record(arm, "RouteMismatch", {"variant", "executed", "serialized", "api", "plan", "input_sha256",
                                       "reduction_order", "timeline", "samples", "reported"})
        _expect(arm, {"variant": variant, "executed": variant}, "RouteMismatch")
        _require(arm["serialized"] is (name != "ping"), "MissingSerializedControl" if name == "serialized" else "RouteMismatch")
        _require(arm["api"] == (None if variant == _SYNC else _API), "DmaProofMismatch")
        _require(arm["input_sha256"] == x, "PayloadMismatch")
        _require(arm["reduction_order"] == _REDUCTION, "ReductionOrder")
        plan = arm["plan"]
        validate_plan_case(plan)
        _expect(plan, {"variant": variant}, "RouteMismatch")
        _expect(plan, {"tokens": _N, "pv_stress": False, "workers": 2, "worker_bytes": 1024}, "MixedConfiguration")
        _require(len(plan["acquisitions"]) == 1, "MixedConfiguration")
        lines[name] = _timeline(arm, weights)
    _require(_identical(arms["ping"]["plan"], arms["serialized"]["plan"]), "MixedConfiguration")
    ping, control = lines["ping"], lines["serialized"]
    metrics = dict(overlap_us=ping["overlap"], critical_path_delta_us=ping["critical"] - control["critical"],
                   stall_reduction_us=control["stall"] - ping["stall"])
    claims = _record(comparison["claims"], "OverlapMismatch", metrics.keys())
    _require(_same(claims["overlap_us"], metrics["overlap_us"]), "OverlapMismatch")
    _require(_same(claims["critical_path_delta_us"], metrics["critical_path_delta_us"]), "CriticalPathMismatch")
    _require(_same(claims["stall_reduction_us"], metrics["stall_reduction_us"]), "StallMismatch")
    return dict(samples_per_arm=count, staged_bytes_per_arm=ping["staged"], statistics=_statistics(arms, count, seed, y),
                dma_bytes={name: line["dma_bytes"] for name, line in lines.items()}, **metrics)


def validate_overlap_evidence(record):
    """Reconcile synthetic diagnostics and matched runs, never a board proof or selection."""
    _record(record, "EvidenceMismatch")
    _require("requires" in record, "MissingDmaProof")
    _require("seed" in record, "MissingSeed")
    _require(_text(record.get("limitations")), "MissingLimitations")
    _envelope(record, "overlap", {"dropped_events", "status", "retained_variant", "seed", "scope", "requires",
                                   "unobserved", "limitations", "provenance", "comparison"})
    _require(record["status"] == "BLOCKED", "MissingBoardTraffic")
    _require(record["retained_variant"] == _SYNC, "UnsafeSelection")
    _require(_identical(record["scope"], _SCOPE), "MixedConfiguration")
    seed = _uint(record["seed"], reason="MissingSeed")
    proof = _record(record["requires"], "MissingDmaProof", _PROOF.keys() | {"session_packet_sha256", "dma_packet_sha256"})
    _expect(proof, _PROOF, "DmaProofMismatch")
    _require(proof["dma_packet_sha256"] is None and proof["session_packet_sha256"] is None, "UnverifiedDmaProof")
    provenance = _record(record["provenance"], "InvalidProvenance")
    _require(provenance.get("clock_unit") == "ns", "ClockUnit")
    _require(provenance.get("host_clock") == "CLOCK_MONOTONIC", "ClockSource")
    _provenance(provenance, False)
    unknown = _record(record["unobserved"], "UnobservableClaim", _UNKNOWN)
    _require(all(value is None for value in unknown.values()), "UnobservableClaim")
    report = dict(kind="synthetic", promoted=False, status="BLOCKED", retained_variant=_SYNC, board_traffic=None,
                  samples_per_arm=None, staged_bytes_per_arm=None, dma_bytes=None, statistics=None,
                  overlap_us=None, critical_path_delta_us=None, stall_reduction_us=None, **unknown)
    if record["comparison"] is not None:
        report.update(_comparison(record["comparison"], seed))
    return report

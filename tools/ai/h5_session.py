"""Offline H5.2C replay. Neither JSON validation nor a sealed capture authenticates a device."""

import hashlib
import re
import struct
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

if __package__:
    from .h5_mapping import (TENSORS, _LAYOUTS, _MODEL, _array, _checked, _expect, _identical,
                             _record, _require, _same, _text, _uint, _w8)
else:
    from h5_mapping import (TENSORS, _LAYOUTS, _MODEL, _array, _checked, _expect, _identical,
                            _record, _require, _same, _text, _uint, _w8)


__all__ = ["validate_lifecycle_scenario", "validate_executor_trace", "validate_session_evidence",
           "validate_measured_candidate", "validate_measured_capture"]

_ROUTE = "graph-sync-fp32"
_CLOCK = "CLOCK_MONOTONIC"
_CAPS = 3  # Packed W8 and synchronous FP32 projection output.
_NONE = 0xffffffff
_MIN, _PANEL, _CONTEXT = 128, 512, 32768
_TICKET = {"plan_id", "session_id", "epoch", "sequence_id", "sequence_no", "generation", "request_id"}
_REQUEST = _TICKET | {"start_position", "valid_tokens", "cancel_token", "deadline_ns"}
_COMPLETION = _TICKET | {"status", "failed_op", "routes", "end_position", "mapping", "finite",
                         "output_offset", "output_bytes", "elapsed_ticks", "macs"}


def _envelope(record, schema, fields, measured):
    _record(record, "EvidenceMismatch")
    _require(record.get("kind") == ("measured" if measured else "synthetic"), "MissingBoardTraffic")
    _require(record.get("promoted") is False, "PromotionForbidden")
    _require(record.get("schema") == "h5.2c." + schema + ".v1", "EvidenceMismatch")
    _record(record, "EvidenceMismatch", fields | {"schema", "kind", "promoted"})
    if "dropped_events" in fields:
        _require(_same(record["dropped_events"], 0), "DroppedEvents")


def _digest(value, reason):
    _require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), reason)
    return value


@dataclass
class _Cursor:
    """Admission consumes attempt IDs. Only publication consumes sequence and position."""

    position: int
    sequence_id: int = 0
    sequence_no: int = 0
    generation: int = 0
    request_id: int = 0
    cancel_token: int = 0

    def admit(self, req, session, plan_id, now):
        _expect(req, {"plan_id": plan_id, "session_id": session["session_id"], "epoch": session["epoch"]},
                "RequestMismatch")
        seq = _uint(req["sequence_id"], positive=True, reason="RequestMismatch")
        _require(not self.sequence_id or seq == self.sequence_id, "RequestMismatch")
        number = _uint(req["sequence_no"], reason="RequestMismatch")
        _require(number > self.sequence_no, "DuplicateSequence")
        _require(number == self.sequence_no + 1, "SequenceGap")
        _require(_uint(req["generation"], reason="StaleGeneration") > self.generation, "StaleGeneration")
        _require(_uint(req["request_id"], reason="RequestMismatch") > self.request_id, "DuplicateRequest")
        _require(_uint(req["cancel_token"], reason="StaleCancellation") > self.cancel_token, "StaleCancellation")
        n = _uint(req["valid_tokens"], 32, positive=True, reason="InvalidTokenCount")
        _require(n <= _PANEL, "InvalidTokenCount")
        _require(n >= _MIN, "UnsupportedShape")
        _require(_same(req["start_position"], self.position) and self.position + n <= _CONTEXT, "PositionConflict")
        _require(now < _uint(req["deadline_ns"], reason="DeadlineExceeded"), "DeadlineExceeded")
        self.sequence_id = seq
        self.generation, self.request_id, self.cancel_token = req["generation"], req["request_id"], req["cancel_token"]

    def publish(self, req):
        self.sequence_no += 1
        self.position += req["valid_tokens"]


# Lifecycle events describe observations, not commands to be executed during replay.
_EVENTS = {
    "open": {"session_id", "epoch", "rc"}, "negotiate": {"version", "capabilities", "arch", "rc"},
    "register": {"epoch", "plan_id", "codes", "outputs", "slot", "slot_generation", "host_rc", "dsp_rc", "writes"},
    "deny": {"reason", "route"}, "accept": _REQUEST | {"slot", "slot_generation", "at_ns"},
    "invoke": {"request_id", "epoch", "thread", "at_ns"},
    "write": {"request_id", "epoch", "slot", "generation", "outputs"},
    "reply": {"request_id", "epoch", "generation", "rc", "disposition", "at_ns"},
    "resolve": {"request_id", "status", "published", "at_ns"}, "resource_denied": {"context", "writes"},
    "session_lost": {"epoch"}, "watchdog": {"request_id", "thread", "at_ns"},
    "cancel": {"request_id", "cancel_token", "thread", "at_ns"},
    "quarantine": {"slot", "slot_generation"}, "invalidate": {"epoch"},
    "reset": {"epoch", "quiesced", "rc"}, "rebuild": {"epoch", "from_epoch", "position", "rc"},
    "close": {"caller"}, "closed": {"caller", "rc"}, "detach": {"epoch", "rc"},
    "dispose": {"slot", "slot_generation"}, "sleep": {"thread", "polls", "held_resources"},
    "wake": {"thread"}, "peek": {"raw", "result", "dequeued"},
    "reader_lost": {"thread"}, "worker_lost": {"thread"},
}
_READER = {"sleep", "wake", "peek", "worker_lost", "reader_lost"}
_PEEKS = {"0x8000042f": ("AEE_ENOMORE", False), "0x0000002f": ("raw_wait", False), "0x00000000": ("ok", True)}


@dataclass
class _Attempt:
    request: dict
    thread: int = 0
    denied: bool = False
    wrote: bool = False
    replied: bool = False
    peek_errors: int = 0
    failure: Optional[str] = None

    @property
    def uncertain(self):
        # A Busy reply explicitly confirms that the grant failed before any write.
        return self.thread != 0 and self.failure not in (None, "Busy")


class _Owner:
    def __init__(self, record):
        self.reader = record["transport"] == "reader_model"
        self.cursor = _Cursor(_uint(record["committed_position"], 32, reason="PositionConflict"))
        _require(self.cursor.position <= _CONTEXT, "PositionConflict")
        self.phase = "retired"
        self.now = self.epoch = self.slot_generation = 0
        self.slot = self.active = self.rebuild_epoch = None
        self.closing = set()
        self.report = dict(kind=record["kind"], promoted=False, denial=None, accepted=0, resolved=0,
                           invocations=0, writes=0, published=0, resolutions=[], rejected_replies=0,
                           invalidated_epochs=[], disposed=0, closed_callers=0, sleeps=0, peek_errors=0, peek_attempts=0)

    def open(self, e):
        _require(self.phase == "retired" and not self.closing, "PrematureReuse")
        _require(_uint(e["epoch"], reason="StaleEpoch") > self.epoch, "StaleEpoch")
        _uint(e["session_id"], positive=True, reason="RequestMismatch")
        _require(_same(e["rc"], 0), "SessionLost")
        self.session, self.epoch, self.phase = e, e["epoch"], "open"
        self.reader_thread, self.reader_phase = 0, "new"
        self.quarantined = False

    def negotiate(self, e):
        _require(self.phase == "open" and not self.closing, "InvalidState")
        caps = _uint(e["capabilities"], 32, reason="CapabilityMismatch")
        arch = _uint(e["arch"], 32, reason="CapabilityMismatch")
        version = _uint(e["version"], 32, reason="CapabilityMismatch")
        if version != 1 or arch != 75 or caps & _CAPS != _CAPS:
            _require(_same(e["rc"], -1), "CapabilityMismatch")
            self.phase, self.denial = "denying", "CapabilityMismatch"
        else:
            _require(_same(e["rc"], 0), "CapabilityMismatch")
            self.phase = "ready"

    def register(self, e):
        _require(self.phase == "ready", "CapabilityMismatch" if self.slot is None else "RepeatedRegistration")
        _require(not self.closing, "Closing")
        _require(_same(e["writes"], []), "WriteBeforeValidation")
        _uint(e["plan_id"], positive=True, reason="UnregisteredPlan")
        _uint(e["slot"], positive=True, reason="InvalidMapping")
        _require(_uint(e["slot_generation"], reason="StaleGeneration") > self.slot_generation, "StaleGeneration")
        self.slot_generation, self.slot = e["slot_generation"], e
        for key in ("codes", "outputs"):
            _require(len(_array(e[key], "InvalidCount")) == 2, "InvalidCount")
            for word in e[key]:
                _uint(word, 32, reason="UnregisteredPlan")
        if e["codes"] != [1, 1]:
            _expect(e, {"host_rc": -1, "dsp_rc": None}, "UnsupportedOp")
            self.phase, self.denial = "denying", "UnsupportedOp"
        elif e["outputs"][0] == e["outputs"][1]:
            _expect(e, {"host_rc": 0, "dsp_rc": -1}, "DuplicateWriter")
            self.phase, self.denial = "denying", "DuplicateWriter"
        else:
            _expect(e, {"host_rc": 0, "dsp_rc": 0}, "UnregisteredPlan")
            _require(e["outputs"] == [3, 4], "BindingMismatch")
            self.phase = "registered"

    def binding(self, e):
        _require(self.slot is not None and _same(e["slot"], self.slot["slot"]), "BindingMismatch")
        _require(_same(e["slot_generation"], self.slot_generation), "StaleGeneration")

    def accept(self, e):
        _require(not self.closing, "Closing")
        _require(self.active is None, "Busy")
        _require(self.phase == "registered", "UnregisteredPlan")
        _require(self.rebuild_epoch is None, "MissingReconciliation")
        _require(not self.reader or self.reader_phase == "sleeping", "InvalidState")
        self.binding(e)
        self.cursor.admit(e, self.session, self.slot["plan_id"], self.now)
        self.active = _Attempt(e)
        self.report["accepted"] += 1

    def reader_event(self, op, e):
        _require(self.reader and self.phase == "registered", "RouteMismatch")
        if op != "peek":
            tid = _uint(e["thread"], positive=True, reason="WrongExecutionThread")
            _require(not self.reader_thread or self.reader_thread == tid, "WrongExecutionThread")
            self.reader_thread = tid
        a = self.active
        if op == "sleep":
            _require(a is None and self.reader_phase in ("new", "dequeued"), "InvalidState")
            _require(_same(e["polls"], 0), "IdlePolling")
            _require(_same(e["held_resources"], 0), "IdleResourceLeak")
            self.report["sleeps"] += 1
            self.reader_phase = "sleeping"
            return
        _require(a is not None and a.thread and not a.replied, "InvalidState")
        if op == "peek":
            _require(self.reader_phase != "dequeued", "RetryAfterDequeue")
            _require(a.peek_errors <= 3, "PeekBudgetExceeded")
        _require(a.failure is None, "InvalidState")
        if op == "wake":
            _require(self.reader_phase == "sleeping", "InvalidState")
            self.reader_phase = "awake"
        elif op == "worker_lost":
            _require(self.reader_phase == "dequeued", "InvalidState")
            self.reader_phase, a.failure = "lost", "WorkerLost"
        else:
            _require(self.reader_phase == "awake", "InvalidState")
            if op == "reader_lost":
                # A dead reader cannot signal failure. Only the owner can bound this wait.
                self.reader_phase = "lost"
                return
            raw = e["raw"]
            _require(type(raw) is str and raw in _PEEKS, "PeekStatusMismatch")
            result, dequeued = _PEEKS[raw]
            _expect(e, {"result": result, "dequeued": dequeued}, "PeekStatusMismatch")
            self.report["peek_attempts"] += 1
            if dequeued:
                self.reader_phase = "dequeued"
            else:
                self.report["peek_errors"] += 1
                a.peek_errors += 1
                if a.peek_errors == 4:
                    a.failure = "ReaderFailed"

    def reply(self, e):
        a = self.active
        _require(type(e["rc"]) is int and -(1 << 31) <= e["rc"] < 1 << 31, "DispatchStatus")
        for key in ("request_id", "generation", "epoch"):
            _uint(e[key], positive=True, reason="StaleCompletion")
        current = (a is not None and a.thread and self.now < a.request["deadline_ns"]
                   and all(e[key] == a.request[key] for key in ("request_id", "generation", "epoch")))
        if e["disposition"] == "reject":
            _require(self.report["invocations"] and (not current or a.failure or a.replied), "CompletionMismatch")
            self.report["rejected_replies"] += 1
            return
        _require(e["disposition"] == "accept" and current, "StaleCompletion")
        _require(not a.replied, "DuplicateCompletion")
        _require(a.failure is None and self.phase == "registered", "StaleCompletion")
        if a.denied:
            _require(e["rc"] == -16 and not a.wrote, "WriteWithoutGrant")
            a.failure = "Busy"
        else:
            _require(e["rc"] == 0 and a.wrote, "CompletionMismatch")
        a.replied = True

    def resolve(self, e):
        a = self.active
        _require(a is not None, "DuplicateResolution")
        _require(_same(e["request_id"], a.request["request_id"]), "StaleCompletion")
        _require(a.replied or a.failure, "MissingCompletion")
        status = a.failure or "ok"
        _require(e["status"] == status, "ResolutionMismatch")
        _require(e["published"] is (status == "ok"), "FailedPublication")
        if status == "DeadlineExceeded":
            _require(self.now == a.request["deadline_ns"], "MissedDeadline")
        else:
            _require(self.now < a.request["deadline_ns"], "DeadlineExceeded")
        _require(not a.uncertain or self.quarantined, "MissingQuarantine")
        if a.uncertain or status == "SessionLost":
            _require(self.phase == "invalid", "LiveUncertainEpoch")
        if status == "ok":
            self.cursor.publish(a.request)
            self.report["published"] += 1
        self.report["resolutions"].append(status)
        self.report["resolved"] += 1
        self.active = None

    def attempt_event(self, op, e):
        a = self.active
        _require(a is not None, "InvalidState")
        req = a.request
        if "request_id" in e:
            _require(_same(e["request_id"], req["request_id"]),
                     "StaleCancellation" if op == "cancel" else "RequestMismatch")
        if op == "quarantine":
            self.binding(e)
            _require(a.uncertain and not self.quarantined, "InvalidState")
            self.quarantined = True
            return
        if op == "invalidate":
            _require(self.phase == "registered" and (a.uncertain or a.failure == "SessionLost"), "InvalidState")
            _require(not a.uncertain or self.quarantined, "MissingQuarantine")
            self.phase = "invalid"
            self.report["invalidated_epochs"].append(self.epoch)
            if a.uncertain:
                self.rebuild_epoch = self.epoch
            return
        _require(a.failure != "SessionLost", "SessionLost")
        _require(a.failure is None and self.phase == "registered", "InvalidState")
        if op == "watchdog":
            tid = _uint(e["thread"], positive=True, reason="DependentDeadline")
            _require(tid not in (a.thread, self.reader_thread), "DependentDeadline")
            _require(self.now == req["deadline_ns"], "MissedDeadline")
            a.failure = "DeadlineExceeded"
            return
        _require(self.now < req["deadline_ns"], "DeadlineExceeded")
        if op == "cancel":
            _require(_same(e["cancel_token"], req["cancel_token"]), "StaleCancellation")
            tid = _uint(e["thread"], positive=True, reason="StaleCancellation")
            _require(tid not in (a.thread, self.reader_thread), "DependentDeadline")
            a.failure = "Cancelled"
        elif op == "session_lost":
            a.failure = "SessionLost"
        elif op == "invoke":
            _require(not a.thread, "BlindReplay")
            _require(not self.closing, "Closing")
            a.thread = _uint(e["thread"], positive=True, reason="WrongExecutionThread")
            self.report["invocations"] += 1
        else:
            _require(a.thread and not a.replied, "InvalidState")
            _require(not self.reader or self.reader_phase == "dequeued", "InvalidState")
            _require(not a.denied and not a.wrote, "WriteWithoutGrant")
            if op == "resource_denied":
                _expect(e, {"context": 0, "writes": []}, "WriteWithoutGrant")
                a.denied = True
            else:  # write
                _expect(e, {"generation": req["generation"]}, "StaleGeneration")
                _expect(e, {"slot": req["slot"], "outputs": self.slot["outputs"]}, "BindingMismatch")
                a.wrote = True
                self.report["writes"] += 1

    def teardown(self, op, e):
        if op == "close":
            caller = _uint(e["caller"], positive=True, reason="InvalidState")
            _require(caller not in self.closing and self.phase not in ("open", "denying"), "InvalidState")
            self.closing.add(caller)
            return
        _require(self.active is None, "PrematureReuse")
        if op == "closed":
            caller = _uint(e["caller"], positive=True, reason="UnconfirmedClose")
            _require(caller in self.closing and self.phase == "retired" and _same(e["rc"], 0), "UnconfirmedClose")
            self.closing.remove(caller)
            self.report["closed_callers"] += 1
        elif op == "dispose":
            _require(self.slot is not None, "DoubleDispose")
            _require(self.phase == "detached", "PrematureReuse")
            self.binding(e)
            self.slot, self.phase = None, "retired"
            self.report["disposed"] += 1
        else:
            if op == "reset":
                _require(self.phase == "invalid" and _same(e["rc"], 0) and e["quiesced"] is True, "UnconfirmedReset")
            else:  # detach
                _require(self.closing and self.phase in ("ready", "denied", "registered", "invalid")
                         and _same(e["rc"], 0), "UnconfirmedClose")
                if self.reader and self.phase == "registered":
                    _require(self.reader_phase == "sleeping", "IdlePolling")
            self.phase = "detached" if self.slot is not None else "retired"

    def step(self, e):
        op = _record(e, "InvalidEvent").get("op")
        _require(type(op) is str and op in _EVENTS, "InvalidEvent")
        _record(e, "InvalidEvent", _EVENTS[op] | {"op"})
        if "at_ns" in e:
            stamp = _uint(e["at_ns"], reason="ClockOrder")
            _require(stamp >= self.now, "ClockOrder")
            self.now = stamp
        if op == "open":
            self.open(e)
            return
        _require(self.epoch, "InvalidState")
        if "epoch" in e and op not in ("accept", "reply"):
            _require(_same(e["epoch"], self.epoch), "StaleEpoch")
        if op == "negotiate":
            self.negotiate(e)
        elif op == "register":
            self.register(e)
        elif op == "deny":
            _require(self.phase == "denying" and e["reason"] == self.denial, "FailureMasked")
            _require(e["route"] is None, "ForcedFallback")
            self.report["denial"], self.phase = self.denial, "denied"
        elif op == "rebuild":
            _require(self.phase == "registered" and not self.closing and self.active is None
                     and self.rebuild_epoch is not None and _same(e["from_epoch"], self.rebuild_epoch)
                     and _same(e["rc"], 0), "MissingReconciliation")
            _require(_same(e["position"], self.cursor.position), "PositionConflict")
            self.rebuild_epoch = None
        elif op == "accept":
            self.accept(e)
        elif op in _READER:
            self.reader_event(op, e)
        elif op == "reply":
            self.reply(e)
        elif op == "resolve":
            self.resolve(e)
        elif op in ("reset", "close", "closed", "detach", "dispose"):
            self.teardown(op, e)
        else:
            self.attempt_event(op, e)

    def finish(self):
        _require(self.active is None, "MissingResolution")
        _require(self.epoch and not self.closing and (self.phase == "retired" or
                 (self.phase == "invalid" and self.quarantined)), "IncompleteCleanup")
        self.report.update(committed_position=self.cursor.position, retained_slots=int(self.slot is not None))
        return self.report


def _lifecycle(record, measured):
    _envelope(record, "lifecycle", {"requested", "clock", "peek_retries", "mutating", "committed_position",
                                   "max_in_flight", "transport", "events"}, measured)
    _expect(record, {"requested": _ROUTE, "clock": _CLOCK, "peek_retries": 3, "mutating": True,
                     "max_in_flight": 1}, "InvalidState")
    _require(record["transport"] == "bounded_rpc" or (not measured and record["transport"] == "reader_model"),
             "RouteMismatch")
    owner = _Owner(record)
    for event in _array(record["events"], "InvalidEvent"):
        owner.step(event)
    return owner.finish()


def validate_lifecycle_scenario(record):
    """Replay single-owner synthetic events, including contained failures and unresolved transport."""
    return _lifecycle(record, False)


# C0 v1. The validated route is the layer-8 gate/up pair across the first B segment cut.
_M, _K = 7680, 2048
_IDS = [17, 18]
_INVENTORY = _LAYOUTS["inventory"]
_ACTIVATION = len(_INVENTORY.capacities) - 1
_X = 128
_Y1 = _X + _PANEL * _K * 4 + 256
_Y3 = _Y1 + _PANEL * _M * 4 + 256
_CAPACITIES = _INVENTORY.capacities[:-1] + [(_Y3 + _PANEL * _M * 4 + 128 + 4095) & ~4095]
_SCALE, _STRIDE, _WEIGHT_BYTES = _w8(_M, _K)
_MAPPING = {"handle", "generation", "capacity", "alignment", "rights", "owner", "cache_policy"}
_HEADER = ("version", "byte_order", "byte_len", "packing_revision")
_TABLES = ("required_caps", "max_tokens", "op_count", "ops_offset", "tensor_count", "tensors_offset",
           "scratch_bytes", "alias_count")
_OP = ("id", "code", "weight", "input", "output", "depends_on", "m", "k", "n", "last_m", "last_k", "last_n")
_VIEW = ("name_id", "slot", "mapping", "role", "generation", "offset", "extent", "dtype", "rank", "shape",
         "strides", "scale_group", "scale_offset", "first_op", "last_op", "alias_slot", "rights")


def _session(session, mappings):
    limits = {"max_mappings": len(_CAPACITIES), "max_tensors": 5, "max_ops": 2, "max_tokens": _PANEL,
              "max_position": _PANEL, "max_scratch": 1}
    _record(session, "CapabilityMismatch", limits.keys() | {"version", "byte_order", "capabilities", "arch",
                                                           "device_id", "epoch", "session_id"})
    _expect(session, {"version": 1, "byte_order": 0x01020304, "arch": 75, "device_id": 75}, "CapabilityMismatch")
    _require(_uint(session["capabilities"], 32, reason="CapabilityMismatch") & _CAPS == _CAPS, "CapabilityMismatch")
    for key in ("epoch", "session_id"):
        _uint(session[key], positive=True, reason="CapabilityMismatch")
    for key, minimum in limits.items():
        _require(_uint(session[key], 32, reason="ResourceLimit") >= minimum, "ResourceLimit")
    _require(len(_array(mappings, "InvalidMapping")) == len(_CAPACITIES), "InvalidMapping")
    handles = set()
    for index, (mapping, capacity) in enumerate(zip(mappings, _CAPACITIES)):
        _record(mapping, "InvalidMapping", _MAPPING)
        handle = _uint(mapping["handle"], positive=True, reason="InvalidMapping")
        _require(handle not in handles, "DuplicateHandle")
        handles.add(handle)
        weight = index != _ACTIVATION
        _expect(mapping, {"generation": session["epoch"]}, "StaleGeneration")
        _expect(mapping, {"rights": 1 if weight else 3}, "MutableWeight" if weight else "PermissionDenied")
        _expect(mapping, {"owner": 1 if weight else 2, "cache_policy": 1}, "InvalidMapping")
        _expect(mapping, {"alignment": 128}, "Misaligned")
        _expect(mapping, {"capacity": capacity}, "OutOfBounds")


def _words(record, fields, bits=32):
    return (_uint(record[key], bits, reason="Overflow") for key in fields)


def _wire_digest(plan):
    # Hash the canonical little-endian wire records with bytes 56..87 zeroed. Never
    # use untrusted counts as allocation sizes or hash a JSON serialization.
    _record(plan, "InvalidPlan", {*_HEADER, *_TABLES, "plan_id", "model_sha256", "digest", "ops", "tensors"})
    _expect(plan, {"model_sha256": _MODEL["model_sha256"]}, "ModelMismatch")
    plan_id = _uint(plan["plan_id"], positive=True, reason="BindingMismatch")
    _require(len(_array(plan["ops"], "InvalidCount")) == 2 and len(_array(plan["tensors"], "InvalidCount")) == 5,
             "InvalidCount")
    digest = hashlib.sha256(struct.pack("<4IQ32s32x8I", *_words(plan, _HEADER), plan_id,
                                         bytes.fromhex(plan["model_sha256"]), *_words(plan, _TABLES)))
    for op in plan["ops"]:
        _record(op, "InvalidPlan", set(_OP))
        digest.update(struct.pack("<12I", *_words(op, _OP)))
    for view in plan["tensors"]:
        _record(view, "InvalidPlan", set(_VIEW))
        for key, reason in (("shape", "InvalidShape"), ("strides", "InvalidStride")):
            _require(len(_array(view[key], reason)) == 2, reason)
            for value in view[key]:
                _uint(value, 32, reason=reason)
        digest.update(struct.pack("<4I3Q12I", *_words(view, _VIEW[:4]), *_words(view, _VIEW[4:7], 64),
                                  *_words(view, _VIEW[7:9]), *view["shape"], *view["strides"], *_words(view, _VIEW[11:])))
    return digest.hexdigest()


def _views(views, mappings):
    names, slots = set(), set()
    end = 0
    for i, v in enumerate(views):
        weight = i < 2
        _require(v["name_id"] not in names, "DuplicateName")
        _require(v["slot"] not in slots, "DuplicateSlot")
        names.add(v["name_id"])
        slots.add(v["slot"])
        _require(v["slot"] == i and v["role"] == (1, 1, 2, 4, 4)[i], "BindingMismatch")
        _require(v["alias_slot"] == _NONE, "IllegalAlias")
        _require(v["mapping"] < len(mappings), "InvalidMapping")
        mapping = mappings[v["mapping"]]
        _require(v["generation"] == mapping["generation"], "StaleGeneration")
        _require(v["rights"] == (1 if i <= 2 else 2), "MutableWeight" if weight else "PermissionDenied")
        _require(v["offset"] + v["extent"] < 1 << 64, "Overflow")
        _require(v["offset"] % 128 == 0, "Misaligned")
        _require(v["offset"] + v["extent"] <= mapping["capacity"], "OutOfBounds")
        _require((v["first_op"], v["last_op"]) == ((0, 0), (1, 1), (0, 1), (0, 1), (1, 1))[i], "InvalidLifetime")
        _require(v["dtype"] == (2 if weight else 1), "UnsupportedDtype")
        width = _K if i == 2 else _M
        _require(v["rank"] == 2 and v["shape"] == ([_M, _K] if weight else [_PANEL, width]), "InvalidShape")
        _require(v["strides"] == ([_STRIDE, 1024] if weight else [width * 4, 4]), "InvalidStride")
        _require((v["scale_group"], v["scale_offset"]) == ((_K, _SCALE) if weight else (0, 0)), "InvalidScale")
        _require(v["extent"] == (_WEIGHT_BYTES if weight else _PANEL * width * 4), "InvalidExtent")
        if weight:
            _require(v["name_id"] == _IDS[i] and (v["mapping"], v["offset"]) == _INVENTORY.placements[_IDS[i] - 1],
                     "WeightBinding")
        else:
            _require(v["mapping"] == _ACTIVATION and v["name_id"] == 199 + i, "BindingMismatch")
            _require(v["offset"] >= end, "Overlap")
            end = v["offset"] + v["extent"]
    _require((views[2]["offset"], views[3]["offset"], views[4]["offset"]) == (_X, _Y1, _Y3), "BindingMismatch")


def _registration(record):
    plan, session = record["plan"], record["session"]
    registration = _record(record["registration"], "UnregisteredPlan",
                           {"host_digest", "dsp_digest", "immutable", "host_rc", "dsp_rc", "writes", "epoch"})
    _require(_same(registration["writes"], 0), "WriteBeforeValidation")
    _expect(registration, {"host_rc": 0, "dsp_rc": 0, "epoch": session["epoch"]}, "UnregisteredPlan")
    _require(registration["immutable"] is True, "MutablePlan")
    digest = _wire_digest(plan)
    _require(digest == plan["digest"] == registration["host_digest"] == registration["dsp_digest"], "DigestMismatch")
    _expect(plan, {"version": 1}, "UnsupportedVersion")
    _expect(plan, {"byte_order": 0x01020304}, "BadByteOrder")
    _expect(plan, {"packing_revision": 1}, "PackingMismatch")
    _expect(plan, {"required_caps": _CAPS}, "CapabilityMismatch")
    _expect(plan, {"op_count": 2, "tensor_count": 5}, "InvalidCount")
    _expect(plan, {"ops_offset": 120, "tensors_offset": 216}, "InvalidOffset")
    _expect(plan, {"byte_len": 656}, "InvalidLength")
    _expect(plan, {"max_tokens": _PANEL}, "UnsupportedShape")
    _expect(plan, {"alias_count": 0}, "IllegalAlias")
    _expect(plan, {"scratch_bytes": 0}, "InvalidScratch")
    first, second = plan["ops"]
    _require(first["id"] != second["id"], "DuplicateOp")
    _require(first["output"] != second["output"], "DuplicateWriter")
    for i, op in enumerate(plan["ops"]):
        _require(op["code"] == 1, "UnsupportedOp")
        _require(op["depends_on"] == _NONE, "DependencyOrder")
        _expect(op, {"m": _M, "k": _K, "n": _PANEL}, "UnsupportedShape")
        _expect(op, {"last_m": 32, "last_k": _K, "last_n": 32}, "InvalidTail")
        _expect(op, {"id": _IDS[i], "weight": i, "input": 2, "output": 3 + i}, "BindingMismatch")
    _views(plan["tensors"], record["mappings"])


# Device timestamps order the operations; object key order is immaterial.
_STEPS = ("power_client", "dcvs", "hvx_power", "hmx_power", "attr_init", "set_serialize", "set_vtcm", "set_hmx",
          "hvx_lock", "crm_acquire", "vtcm_query", "bind_scratch", "hmx_lock", "execute", "safe_point", "drain",
          "hmx_unlock", "crm_release", "hvx_unlock", "hmx_down", "hvx_down", "destroy")
_DETAIL = {
    "crm_acquire": {"context", "requested_bytes"}, "vtcm_query": {"context", "grant_id", "granted_bytes"},
    "bind_scratch": {"grant_id", "capacity", "bias_skip", "reservation_bytes"},
    "hmx_lock": {"context"}, "execute": {"grant_id", "issued"}, "drain": {"completed"},
    "hmx_unlock": {"context"}, "crm_release": {"context"},
}
_STEP_FIELDS = {name: {"thread", "at_us", "rc"}.union(_DETAIL.get(name, ())) for name in _STEPS}
_ISSUED = {"reads": 4, "writes": 2, "dma": 0}


def _resources(resource, packs, limit, grants, host_ns, measured):
    _record(resource, "MissingResourceResult", {"execution_thread", "clock", "steps", "release_requested_us",
                                                 "release_bound_us", "idle_us"})
    _require(resource["clock"] == "HAP_perf_get_time_us", "ClockSource")
    tid = _uint(resource["execution_thread"], positive=True, reason="WrongExecutionThread")
    steps = _record(resource["steps"], "MissingResourceResult")
    _require("vtcm_query" in steps, "MissingGrant")
    _require(steps.keys() == _STEP_FIELDS.keys(), "MissingResourceResult")
    previous = 0
    for name in _STEPS:
        step = _record(steps[name], "MissingResourceResult", _STEP_FIELDS[name])
        _require(_same(step["rc"], 0), "ResourceFailure")
        _require(_same(step["thread"], tid), "WrongExecutionThread")
        stamp = _uint(step["at_us"], reason="ResourceOrder")
        _require(stamp >= previous if measured else stamp > previous,
                 "DrainRequired" if name in ("drain", "hmx_unlock") else "ResourceOrder")
        previous = stamp
    _require((previous - steps["power_client"]["at_us"]) * 1000 <= host_ns, "ResourceOrder")
    acquire, query, bind = steps["crm_acquire"], steps["vtcm_query"], steps["bind_scratch"]
    context = _uint(acquire["context"], positive=True, reason="ResourceFailure")
    for name in ("vtcm_query", "hmx_lock", "hmx_unlock", "crm_release"):
        _require(_same(steps[name]["context"], context), "ResourceContext")
    requested = _uint(acquire["requested_bytes"], positive=True, reason="ResourceFailure")
    granted = _uint(query["granted_bytes"], positive=True, reason="MissingGrant")
    _require(granted <= requested <= min(limit, 8 << 20), "ResourceLimit")
    grant = _uint(query["grant_id"], positive=True, reason="MissingGrant")
    _require(grant not in grants, "StaleScratch")
    grants.add(grant)
    _expect(bind, {"capacity": granted, "grant_id": grant}, "StaleScratch")
    _expect(steps["execute"], {"grant_id": grant}, "StaleScratch")
    skip = _uint(bind["bias_skip"], reason="ScratchAccounting")
    _require(skip < 2048, "ScratchAccounting")
    # K2048, one staged M32 slab, four temporaries and four accumulator slots.
    fixed = 2048 + 4 * _K * 4 + ((_STRIDE + 2047) & ~2047) + 4 * 8192
    reservation = skip + fixed + packs * ((_K // 32) * 2048 + 2048)
    _require(reservation <= granted, "ScratchExhausted")
    _require(_same(bind["reservation_bytes"], reservation), "ScratchAccounting")
    for counts in (steps["execute"]["issued"], steps["drain"]["completed"]):
        _require(_identical(counts, _ISSUED), "DrainRequired")
    bound = 100_000 if measured else 100
    _require(_same(resource["release_bound_us"], bound), "ReleaseDeadline")
    release = resource["release_requested_us"]
    if not measured or release is not None:
        _uint(release, reason="ReleaseDeadline")
        # A board callback can arrive while a final drain is already in progress.
        released = steps["crm_release"]["at_us"]
        start = acquire["at_us"] if measured else steps["execute"]["at_us"]
        last = released if measured else steps["safe_point"]["at_us"]
        _require(start <= release <= last and released - release <= bound, "ReleaseDeadline")
    _require(_uint(resource["idle_us"], reason="IdleResourceLeak") >= previous, "IdleResourceLeak")
    return granted, reservation


@lru_cache(maxsize=32)
def _synthetic_payload(width, start, n, sign):
    # The offline challenges are signed ramps. Hash all live token-major words
    # independently of the two supplied digests, retaining only a row-sized ramp.
    count = width + n - 1
    first = sign * (start + 1)
    ramp = memoryview(struct.pack(f"<{count}f", *range(first, first + sign * count, sign)))
    digest = hashlib.sha256()
    for row in range(n):
        digest.update(ramp[4 * row:4 * (row + width)])
    return digest.hexdigest()


_KERNEL = {"device": "cdsp", "implementation": "hmx.w8", "tag": "HMI1", "mode": 7}
_M6 = {**_KERNEL, "method": "0x06030200", "reply_bytes": 116, "profile_version": None, "status": 0, "unlock_rc": 0}
_EXECUTED = _KERNEL.keys() | {"op_id", "dispatch", "status", "checked", "tensor", "weight_handle", "weight_offset",
                               "staged_w_bytes", "input_slot", "input_sha256", "output_slot", "offset", "written_bytes",
                               "m", "k", "n", "last_n", "x_packs", "panels", "epilogue"}
_REFERENCE = _M6.keys() | {"tensor", "input_sha256", "m", "k", "n", "checked", "sha256"}
_TURN = {"dispatch", "submit_ns", "returned_ns", "request", "bindings", "plan_digest", "input_before", "input_after",
         "published_x_bytes", "acquired_y_bytes", "resources", "ops", "completion", "references", "readbacks", "guards"}


def _products(turn, record, packs, measured):
    req = turn["request"]
    n, start = req["valid_tokens"], req["start_position"]
    xb, yb = n * _K * 4, n * _M * 4
    views = record["plan"]["tensors"]
    x, y1, y3 = views[2:]
    source = _digest(turn["input_before"], "SharedInputMismatch")
    _require(turn["input_after"] == source, "InputMutation")
    if not measured:
        _require(source == _synthetic_payload(_K, start, n, 1), "SharedInputMismatch")
    _require(_same(turn["published_x_bytes"], xb), "MissingPublish")
    _require(_same(turn["acquired_y_bytes"], 2 * yb), "MissingAcquire")
    _require(len(_array(turn["ops"], "DispatchCount")) == 2, "DispatchCount")
    _require(len(_array(turn["references"], "ReferenceCoverage")) == 2, "ReferenceCoverage")
    _require(len(_array(turn["readbacks"], "OutputCoverage")) == 2, "OutputCoverage")
    for i, y in enumerate((y1, y3)):
        w, tensor = views[i], TENSORS[_IDS[i] - 1]
        op = _record(turn["ops"][i], "DispatchStatus", _EXECUTED)
        _expect(op, {"dispatch": turn["dispatch"], "op_id": _IDS[i]}, "DispatchCount")
        _expect(op, _KERNEL, "RouteMismatch")
        _expect(op, {"epilogue": "fp32"}, "RouteMismatch")
        _expect(op, {"status": 0}, "DispatchStatus")
        _expect(op, {"m": _M, "k": _K, "n": n}, "UnsupportedShape")
        _expect(op, {"last_n": (n - 1) % 32 + 1}, "InvalidTail")
        _expect(op, {"x_packs": packs, "panels": 1}, "ScratchAccounting")
        _expect(op, {"tensor": tensor, "weight_handle": record["mappings"][w["mapping"]]["handle"],
                     "weight_offset": w["offset"], "staged_w_bytes": w["extent"]}, "WeightBinding")
        _expect(op, {"input_slot": x["slot"], "input_sha256": source}, "SharedInputMismatch")
        _expect(op, {"output_slot": y["slot"], "offset": y["offset"]}, "BindingMismatch")
        _expect(op, {"written_bytes": yb}, "InvalidExtent")
        _expect(op, {"checked": n * _M}, "OutputCoverage")

        ref = _record(turn["references"][i], "ReferenceRoute", _REFERENCE)
        _expect(ref, _M6, "ReferenceRoute")
        _expect(ref, {"tensor": tensor, "input_sha256": source, "m": _M, "k": _K, "n": n}, "ReferenceBinding")
        _expect(ref, {"checked": n * _M}, "ReferenceCoverage")
        expected = _digest(ref["sha256"], "ReferenceBinding")
        if not measured:
            _require(expected == _synthetic_payload(_M, start, n, 1 if i == 0 else -1), "ReferenceBinding")
        observed = _record(turn["readbacks"][i], "OutputCoverage", {"slot", "mapping", "offset", "bytes", "sha256"})
        _expect(observed, {"slot": y["slot"], "mapping": y["mapping"], "offset": y["offset"]}, "BindingMismatch")
        _expect(observed, {"bytes": yb}, "OutputCoverage")
        _require(observed["sha256"] == expected, "ProjectionMismatch")
    _require(turn["references"][0]["sha256"] != turn["references"][1]["sha256"], "ReferenceBinding")

    # The completion bounds the outputs, but the gap is *not* part of either write.
    capacity = record["mappings"][x["mapping"]]["capacity"]
    gaps = ((0, x["offset"]), (x["offset"] + xb, y1["offset"]), (y1["offset"] + yb, y3["offset"]),
            (y3["offset"] + yb, capacity))
    _require(len(_array(turn["guards"], "GuardCoverage")) == len(gaps), "GuardCoverage")
    for guard, (a, b) in zip(turn["guards"], gaps):
        _record(guard, "GuardCoverage", {"offset", "checked_bytes", "changed_bytes"})
        _expect(guard, {"offset": a, "checked_bytes": b - a}, "GuardCoverage")
        _expect(guard, {"changed_bytes": 0}, "GuardChanged")

    reply = _record(turn["completion"], "CompletionMismatch", _COMPLETION)
    _require(all(_same(reply[key], req[key]) for key in _TICKET), "StaleCompletion")
    _expect(reply, {"finite": 1}, "NonFinite")
    _expect(reply, {"status": 0, "failed_op": _NONE, "routes": 1, "end_position": start + n, "mapping": y1["mapping"],
                    "output_offset": y1["offset"], "output_bytes": y3["offset"] + yb - y1["offset"],
                    "macs": 2 * n * _M * _K}, "CompletionMismatch")
    elapsed = _uint(reply["elapsed_ticks"], positive=True, reason="CompletionMismatch")
    steps = turn["resources"]["steps"]
    _require(steps["crm_release"]["at_us"] - steps["crm_acquire"]["at_us"] <= elapsed
             and elapsed * 1000 <= turn["returned_ns"] - turn["submit_ns"], "CompletionMismatch")


_CLASS = {"negotiate": "setup", "register": "setup", "execute": "data", "ack": "ack", "check_epoch": "recovery",
          "close": "teardown"}
_CALL = {"id", "op", "kind", "request_id", "logical_ops", "tensor_arg_bytes", "packed_w_copy_bytes", "rc"}


def _call_order(turns):
    yield "negotiate", None
    yield "register", None
    for i, turn in enumerate(turns):
        if i:
            yield "check_epoch", None
        yield "execute", turn
        yield "ack", turn
    yield "close", None


def _submissions(calls, turns):
    counts = dict.fromkeys(_CLASS.values(), 0)
    _require(len(_array(calls, "DispatchCount")) == 3 * len(turns) + 2, "DispatchCount")
    for index, (call, (expected, turn)) in enumerate(zip(calls, _call_order(turns)), 1):
        _record(call, "SubmissionClass", _CALL)
        op = call["op"]
        _require(type(op) is str and op in _CLASS and call["kind"] == _CLASS[op], "SubmissionClass")
        _require(op != "register" or index == 2, "RepeatedRegistration")
        _require(_same(call["logical_ops"], _IDS if op == "execute" else []),
                 "DispatchCount" if op == "execute" else "SubmissionClass")
        _require(op == expected and _same(call["id"], index), "DispatchCount")
        _expect(call, {"request_id": turn["request"]["request_id"] if turn else None}, "RequestMismatch")
        if op == "execute":
            _require(_same(turn["dispatch"], index), "DispatchCount")
        _expect(call, {"rc": 0}, "DispatchStatus")
        _expect(call, {"tensor_arg_bytes": 0}, "TensorResubmission")
        _expect(call, {"packed_w_copy_bytes": 0}, "WarmWeightCopy")
        counts[call["kind"]] += 1
    return counts


def _panels(remaining):
    # C0 nextPanel redistributes a sub-minimum tail, rather than padding or omitting it.
    _require(remaining >= _MIN, "UnsupportedShape")
    while remaining:
        n = _PANEL - _MIN if _PANEL < remaining < _PANEL + _MIN else min(remaining, _PANEL)
        yield n
        remaining -= n


def _executor(record, measured):
    _envelope(record, "executor", {"dropped_events", "route", "session", "host_clock", "packing_transform", "model_bytes",
                                  "tokens", "mappings", "plan", "registration", "calls", "turns"}, measured)
    _expect(record, {"model_bytes": _MODEL["model_bytes"]}, "ModelMismatch")
    _expect(record, {"packing_transform": 0}, "PackingMismatch")
    _expect(record, {"host_clock": _CLOCK}, "ClockSource")
    route = _record(record["route"], "RouteMismatch", {"requested", "selected", "reported", "transport", "fallback",
                                                       "explicit_dma", "fusion"})
    _expect(route, {"requested": _ROUTE, "selected": _ROUTE, "reported": _ROUTE, "fallback": None}, "ForcedFallback")
    _require(route["transport"] != "poll_forever", "UnboundedExecution")
    _expect(route, {"transport": "bounded_rpc", "explicit_dma": False, "fusion": False}, "RouteMismatch")
    session, mappings = record["session"], record["mappings"]
    _session(session, mappings)
    _registration(record)
    tokens = _uint(record["tokens"], 32, positive=True, reason="InvalidTokenCount")
    _require(tokens <= min(session["max_position"], _CONTEXT), "PositionConflict")
    chunks = list(_panels(tokens))
    turns = _array(record["turns"], "PanelCoverage")
    _require(len(turns) == len(chunks), "PanelCoverage")
    cursor = _Cursor(0)
    grants, sizes = set(), []
    end = high = 0
    for n, turn in zip(chunks, turns):
        _record(turn, "PanelCoverage", _TURN)
        _require(turn["plan_digest"] == record["plan"]["digest"], "DigestMismatch")
        _require(len(_array(turn["bindings"], "BindingMismatch")) == len(mappings), "BindingMismatch")
        for binding, mapping in zip(turn["bindings"], mappings):
            _record(binding, "BindingMismatch", _MAPPING)
            _expect(binding, {"generation": mapping["generation"]}, "StaleGeneration")
            _expect(binding, mapping, "BindingMismatch")
        submit = _uint(turn["submit_ns"], reason="ClockOrder")
        returned = _uint(turn["returned_ns"], reason="ClockOrder")
        _require(end <= submit < returned, "ClockOrder")
        req = _record(turn["request"], "RequestMismatch", _REQUEST)
        cursor.admit(req, session, record["plan"]["plan_id"], submit)
        _require(req["valid_tokens"] == n, "PanelCoverage")
        _require(returned < req["deadline_ns"], "DeadlineExceeded")
        packs = (n + 63) // 64
        granted, reserved = _resources(turn["resources"], packs, session["max_scratch"], grants, returned - submit, measured)
        _products(turn, record, packs, measured)
        cursor.publish(req)
        sizes.append(granted)
        high, end = max(high, reserved), returned
    counts = _submissions(record["calls"], turns)
    words = _checked(2 * _M * cursor.position)
    return dict(kind=record["kind"], promoted=False, submissions=counts, chunks=chunks, logical_ops=2 * counts["data"],
                macs=_checked(words * _K), compared_words=words, live_output_bytes=_checked(4 * words),
                warm_packed_w_copy_bytes=0, granted_bytes=sizes, derived_vtcm_reservation_bytes=high)


def validate_executor_trace(record):
    """Check a synthetic forced pair against its registration, live grants and plain method-6 bindings."""
    return _executor(record, False)


# Echoes use one 64-byte slot. Request IDs and numeric handles may repeat across
# sessions; checking only IDs or comparing a multiset of replies would miss leaks.
_CYCLE = {"epoch", "session_id", "slot", "open_rc", "register_rc", "slot_generation", "before_first_write",
          "requests", "close_rc", "live_slots"}
_ECHO = {"request_id", "generation", "accepted_ns", "deadline_ns", "input", "submit_ns", "cancel_ns", "replies",
         "resolutions", "guards", "returned_generation"}
_REPLY = {"epoch", "request_id", "generation", "output", "rc", "at_ns"}
_RESOLUTION = {"request_id", "status", "at_ns"}
_GUARDS = ["a5" * 16, "5a" * 16]


def _echo(req, epoch, number, previous):
    _record(req, "MissingTraffic", _ECHO)
    _require(_same(req["request_id"], number), "RequestMismatch")
    _require(_same(req["generation"], number), "StaleGeneration")
    _require(_same(req["returned_generation"], number), "LeakedSlot")
    _require(_identical(req["guards"], _GUARDS), "GuardChanged")
    payload = req["input"]
    _require(type(payload) is str and len(payload) in (16, 32, 64, 128), "InvalidChallenge")
    _require(payload == struct.pack("<II", epoch, number).hex() * (len(payload) // 16), "InvalidChallenge")
    accepted = _uint(req["accepted_ns"], reason="ClockOrder")
    deadline = _uint(req["deadline_ns"], reason="DeadlineExceeded")
    _require(previous <= accepted, "ClockOrder")
    resolutions = _array(req["resolutions"], "MissingResolution")
    _require(resolutions, "MissingResolution")
    _require(len(resolutions) == 1, "DuplicateResolution")
    result = _record(resolutions[0], "MissingResolution", _RESOLUTION)
    _require(_same(result["request_id"], number), "StaleCompletion")
    resolved = _uint(result["at_ns"], reason="ClockOrder")
    _require(resolved < deadline, "DeadlineExceeded")
    replies = _array(req["replies"], "MissingCompletion")
    _require(len(replies) <= 1, "DuplicateCompletion")
    if req["cancel_ns"] is not None:
        _require(req["submit_ns"] is None and not replies and result["status"] == "cancelled", "CancellationMismatch")
        _require(accepted <= _uint(req["cancel_ns"], reason="CancellationMismatch") <= resolved, "CancellationMismatch")
        return resolved, 0
    _require(result["status"] == "ok" and req["submit_ns"] is not None, "CancellationMismatch")
    _require(replies, "MissingCompletion")
    reply = _record(replies[0], "MissingCompletion", _REPLY)
    _require(_same(reply["epoch"], epoch) and _same(reply["request_id"], number)
             and _same(reply["generation"], number), "StaleCompletion")
    _require(_same(reply["rc"], 0), "DispatchStatus")
    _require(reply["output"] == payload, "CrossSessionLeak")
    submit = _uint(req["submit_ns"], reason="ClockOrder")
    returned = _uint(reply["at_ns"], reason="ClockOrder")
    _require(returned < deadline, "DeadlineExceeded")
    _require(accepted <= submit < returned <= resolved, "ClockOrder")
    return resolved, len(payload) // 2


def _traffic(cycles):
    _array(cycles, "MissingTraffic")
    data = cancelled = previous = epoch = 0
    sessions, widths = set(), set()
    for cycle in cycles:
        _record(cycle, "MissingTraffic", _CYCLE)
        _require(_uint(cycle["epoch"], 32, reason="StaleEpoch") > epoch, "StaleEpoch")
        epoch = cycle["epoch"]
        session = _uint(cycle["session_id"], positive=True, reason="StaleEpoch")
        _require(session not in sessions, "StaleEpoch")
        sessions.add(session)
        _uint(cycle["slot"], positive=True, reason="InvalidMapping")
        _require(_same(cycle["slot_generation"], epoch), "StaleGeneration")
        _expect(cycle, {"open_rc": 0, "register_rc": 0}, "UnregisteredPlan")
        _require(cycle["before_first_write"] == "00" * 64, "CrossSessionLeak")
        before_data, before_cancel = data, cancelled
        for number, req in enumerate(_array(cycle["requests"], "MissingTraffic"), 1):
            previous, width = _echo(req, epoch, number, previous)
            if width:
                widths.add(width)
                data += 1
            else:
                cancelled += 1
        _require(_same(cycle["close_rc"], 0), "UnconfirmedClose")
        _require(_same(cycle["live_slots"], 0), "LeakedSlot")
        _require(data > before_data and cancelled > before_cancel, "UnmixedWorkload")
    _require(data >= 10_000, "InsufficientSubmissions")
    _require(len(sessions) >= 2 and len(widths) >= 2, "UnmixedWorkload")
    total = _checked(data + cancelled)
    return dict(sessions=len(sessions), accepted=total, resolved=total, data_submissions=data, cancelled=cancelled,
                hangs=0, duplicate_completions=0, accepted_stale=0, guard_failures=0, leaked_slots=0, cross_session_leaks=0)


_UNKNOWN = {"driver_capacity_bytes", "kernel_smmu_iovas", "physical_dram_bytes", "driver_dma_bytes",
            "continuous_peak_pss_bytes", "vtcm_scratch_peak_bytes"}
_PINS = {"arch": 75, "host_clock": _CLOCK, "clock_unit": "ns", "target": "aarch64-linux-gnu", "cpu": "cortex_a78c",
         "optimize": "ReleaseFast", "affinity": [0, 1, 2, 3]}
_PROVENANCE = _PINS.keys() | _MODEL.keys() | {"source", "transport", "board_traffic", "raw_transport_sha256",
               "fastrpc_sha256", "cdsp_image_sha256", "sdk", "zig", "hexagon_toolchain", "power_policy",
               "temperature_mc", "host_sha256", "skeleton_sha256", "board", "threads"}


def _provenance(p, measured):
    reason = "InvalidProvenance"
    _record(p, reason, _PROVENANCE)
    _expect(p, _MODEL, "ModelMismatch")
    _expect(p, _PINS, reason)
    if measured:
        _expect(p, {"source": "board", "transport": "fastrpc", "threads": 2, "sdk": None, "zig": "0.17.1",
                    "hexagon_toolchain": "443d69222de81c39c48b8167acb5fafb6f9affdd"}, reason)
        _require(_text(p["board"]) and p["board"] != "synthetic-v75", reason)
        for key in ("raw_transport_sha256", "fastrpc_sha256", "host_sha256", "skeleton_sha256"):
            _digest(p[key], reason)
        if p["cdsp_image_sha256"] is not None:
            _digest(p["cdsp_image_sha256"], reason)
        _require(p["temperature_mc"] is None or type(p["temperature_mc"]) is int, reason)
        _require(p["power_policy"] is None or type(p["power_policy"]) is dict, reason)
    else:
        _require(p["board_traffic"] is None, "SyntheticBoardClaim")
        _expect(p, {"source": "offline_fixture", "transport": "synthetic", "raw_transport_sha256": None,
                    "fastrpc_sha256": None, "cdsp_image_sha256": None, "sdk": None, "power_policy": None,
                    "temperature_mc": None, "zig": "synthetic-0.17", "hexagon_toolchain": "synthetic-v75",
                    "host_sha256": "a" * 64, "skeleton_sha256": "b" * 64, "board": "synthetic-v75", "threads": 4}, reason)


def _session_evidence(record, measured):
    _record(record, "EvidenceMismatch")
    _require("executor" in record, "MissingExecutorTrace")
    _require("cycles" in record, "MissingTraffic")
    _require(_text(record.get("limitations")), "MissingLimitations")
    _envelope(record, "session", {"dropped_events", "provenance", "policy", "unobserved", "limitations", "executor",
                                 "cycles"}, measured)
    p = record["provenance"]
    _provenance(p, measured)
    _record(record["unobserved"], "UnobservableClaim", _UNKNOWN)
    _require(all(value is None for value in record["unobserved"].values()), "UnobservableClaim")
    primary = _executor(record["executor"], measured)
    _require(primary["chunks"] == [256], "PanelCoverage")
    capacities = [m["capacity"] for m in record["executor"]["mappings"]]
    policy = _record(record["policy"], "MappingLimit", {"mapped_budget_bytes", "segment_limit_bytes", "max_mappings"})
    for key, required, maximum in (("mapped_budget_bytes", _checked(sum(capacities)), 1536 << 20),
                                    ("segment_limit_bytes", max(capacities), 256 << 20), ("max_mappings", len(capacities), 8)):
        _require(required <= _uint(policy[key], reason="MappingLimit") <= maximum, "MappingLimit")
    traffic = _traffic(record["cycles"])
    if measured:
        _require(_same(p["board_traffic"], traffic["data_submissions"]), "MissingBoardTraffic")
    return dict(kind=record["kind"], promoted=False, board_traffic=p["board_traffic"], executor=primary,
                **traffic, **record["unobserved"])


def validate_session_evidence(record):
    """Replay synthetic controls only. A declared board count is not a trace."""
    return _session_evidence(record, False)


def _runner():
    # Import the raw codec only for board records. Replay never launches a probe.
    if __package__:
        from . import h5_session_runner as runner
    else:
        import h5_session_runner as runner
    return runner


def validate_measured_candidate(record):
    """Reconcile normalized board observations and their pins; raw byte replay requires the sealed directory."""
    _envelope(record, "candidate", {"provenance", "session", "executor_traces", "lifecycle", "limitations"}, True)
    _require(_text(record["limitations"]), "MissingLimitations")
    runner = _runner()
    meta = _record(record["provenance"], "InvalidProvenance")
    runner.check_provenance(meta)
    commands = _record(meta.get("commands"), "MissingBoardTraffic", set(runner.MODES))
    for command in commands.values():
        _record(command, "InvalidProvenance")
        _expect(command, {"exit": 0, "timed_out": False}, "MissingBoardTraffic")
        for key in ("stdout_sha256", "stderr_sha256"):
            _digest(command.get(key), "MissingBoardTraffic")
    session = _session_evidence(record["session"], True)
    provenance = record["session"]["provenance"]
    _require(provenance["raw_transport_sha256"] == commands["traffic"]["stdout_sha256"], "ProvenanceMismatch")
    primary = record["session"]["executor"]
    traces = _array(record["executor_traces"], "MissingExecutorTrace")
    _require(len(traces) == 2, "MissingExecutorTrace")
    summaries = []
    previous = primary["session"]["epoch"]
    for trace, chunks in zip(traces, ([384, 129], [512, 128])):
        summary = _executor(trace, True)
        _require(summary["chunks"] == chunks, "PanelCoverage")
        _require(trace["session"]["epoch"] > previous, "StaleEpoch")
        previous = trace["session"]["epoch"]
        summaries.append(summary)
    lifecycle = _lifecycle(record["lifecycle"], True)
    _expect(lifecycle, {"accepted": 1, "invocations": 1, "published": 1, "disposed": 1, "retained_slots": 0,
                        "committed_position": 256, "closed_callers": 1}, "LifecycleMismatch")
    events = record["lifecycle"]["events"]
    _require([e["op"] for e in events] == ["open", "negotiate", "register", "accept", "invoke", "write", "reply",
                                          "resolve", "close", "detach", "dispose", "closed"], "LifecycleMismatch")
    _expect(events[3], primary["turns"][0]["request"], "LifecycleMismatch")
    _expect(events[3], {"slot": primary["mappings"][_ACTIVATION]["handle"], "slot_generation": primary["session"]["epoch"]},
            "LifecycleMismatch")
    runner.check_bindings(record)
    return {"measured_schema": "PASS", "promoted": False,
            "measured_summary": {"session": session, "executor_traces": summaries, "lifecycle": lifecycle}}


def validate_measured_capture(capture_dir: Path):
    """Verify the complete manifest, reconstruct every observation from raw logs, and compare the analysis."""
    if __package__:
        from . import h5_timer_runner as capture
    else:
        import h5_timer_runner as capture
    runner = _runner()
    root = Path(capture_dir)
    _require(root.is_dir(), "CaptureIncomplete")
    files = {path.name: path for path in root.iterdir()}
    expected = {"metadata.json", "manifest.json", "manifest.sha256", "candidate.json", "analysis.json"}
    expected.update(mode + ext for mode in runner.MODES for ext in (".out", ".err"))
    _require(expected <= files.keys(), "CaptureIncomplete")
    _require(files.keys() == expected and all(not p.is_symlink() and p.is_file() for p in files.values()), "ManifestMismatch")

    def load(name, reason):
        try:
            return capture.load(files[name])
        except (OSError, ValueError) as error:
            raise ValueError(reason) from error

    seal = capture.digest(files["manifest.json"])
    _require(files["manifest.sha256"].read_bytes() == (seal + "\n").encode(), "ManifestMismatch")
    manifest = capture.manifest(root)
    _require(_identical(manifest, load("manifest.json", "ManifestMismatch")), "ManifestMismatch")
    hashes = {entry["path"]: entry["sha256"] for entry in manifest}
    meta = _record(load("metadata.json", "InvalidProvenance"), "InvalidProvenance")
    candidate = _record(load("candidate.json", "MeasuredSchema"), "MeasuredSchema")
    _require(_identical(meta, candidate.get("provenance")), "ProvenanceMismatch")
    report = validate_measured_candidate(candidate)
    for mode in runner.MODES:
        _expect(meta["commands"][mode], {"stdout_sha256": hashes[mode + ".out"], "stderr_sha256": hashes[mode + ".err"]},
                "ProvenanceMismatch")
    try:
        reconstructed = runner.candidate(root, meta)
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, StopIteration, OverflowError) as error:
        raise ValueError("ReplayMismatch") from error
    _require(_identical(reconstructed, candidate), "ReplayMismatch")
    analysis = _record(load("analysis.json", "AnalysisMismatch"), "AnalysisMismatch")
    _require(analysis.get("promoted") is False, "PromotionForbidden")
    _require(_identical(analysis, report), "AnalysisMismatch")
    return report

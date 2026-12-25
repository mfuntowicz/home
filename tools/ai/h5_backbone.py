"""Offline H5.2I composition, private-append replay and physical-call accounting.

The diagnostic compares two supplied synthetic observations. Neither that
comparison nor the separate timing ledger authenticates a device or a model.
"""

import hashlib
import json
import math
import struct

if __package__:
    from .h5_mapping import (TENSORS, _INVENTORY, _MODEL, _array, _expect, _identical,
                             _record, _require, _same, _text, _uint)
    from .h5_session import (_CONTEXT, _MIN, _PANEL, _REQUEST, _TICKET, _Cursor,
                             _digest, _panels)
    from .h5_timer_gate import _ABI
else:
    from h5_mapping import (TENSORS, _INVENTORY, _MODEL, _array, _expect, _identical,
                            _record, _require, _same, _text, _uint)
    from h5_session import (_CONTEXT, _MIN, _PANEL, _REQUEST, _TICKET, _Cursor,
                            _digest, _panels)
    from h5_timer_gate import _ABI


__all__ = ["validate_case", "validate_executor_evidence"]

_SYNTHETIC = {"kind": "synthetic", "decision": "BLOCKED", "promoted": False}
_GRAPH, _M6 = "graph-sync-fp32", "hmx-q8-method6"
_LAYERS = ("conv", "conv") + ("full", "conv", "sliding", "conv") * 5 + ("full", "conv")
_WINDOW, _HISTORY = 256, 6
_WIDTH, _VOCAB = 2048, 128000


def _synthetic(record):
    _record(record, "SyntheticEvidence")
    _expect(record, _SYNTHETIC, "SyntheticEvidence")
    _require(record.get("board_traffic") is None, "SyntheticEvidence")
    _require(record.get("measured_speedup") is None, "PerformanceClaim")


def _json_digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


def _tokens(ids, count, reason, vocabulary=_VOCAB):
    _require(len(_array(ids, reason)) == count, reason)
    _require(all(type(t) is int and 0 <= t < vocabulary for t in ids), reason)


def _blocks(blocks):
    _require(len(_array(blocks, "LayerCoverage")) == len(_LAYERS), "LayerCoverage")
    for i, (block, kind) in enumerate(zip(blocks, _LAYERS)):
        _expect(_record(block, "LayerCoverage"), {"layer": i}, "LayerCoverage")
        _require(block.get("kind") == kind, f"BranchMismatch layer={i}")
        yield i, kind, block


# Diagnostic rows: absolute owner, then either B*x or K and V, all little endian.
_ROW = {"conv": struct.Struct("<I2f"), "full": struct.Struct("<I4f"), "sliding": struct.Struct("<I4f")}
_F32 = struct.Struct("<f")
_TAP_BYTES = 4 * _F32.size  # operator residual pair followed by FFN output pair


def _binary(value, size, reason):
    _require(type(value) is str and len(value) == 2 * size, reason)
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise ValueError(reason) from None
    _require(len(raw) == size, reason)
    return raw


def _vector(reference, observed, position=None):
    label, width = ("Hidden", 2) if position is None else ("Logit", 8)
    reason = label + "Coverage"
    for values in (reference, observed):
        _require(len(_array(values, reason)) == width, reason)
    location = "" if position is None else f" position={position}"
    for channel, (a, b) in enumerate(zip(reference, observed)):
        for value in (a, b):
            _require(type(value) in (float, int) and abs(value) <= 3.4028234663852886e38, reason)
        # In particular, do not collapse -0.0 and +0.0 or use a near-zero tolerance.
        if _F32.pack(a) != _F32.pack(b):
            raise ValueError(f"{label}Mismatch{location} channel={channel}")


def _tap_slices(cpu, chunks, prefix, end):
    taps = _array(cpu.get("taps"), "TapCoverage")
    _require(len(taps) == len(_LAYERS), "TapCoverage")
    reference = []
    for layer in taps:
        raw = _binary(layer, end * _TAP_BYTES, "TapCoverage")
        _require(all(math.isfinite(x) for x, in _F32.iter_unpack(raw)), "NonFinite")
        reference.append(memoryview(raw))
    start, sizes, seen = prefix, [], set()
    for chunk in _array(chunks, "PanelCoverage"):
        _record(chunk, "PanelCoverage", {"request_id", "start_position", "valid_tokens", "blocks"})
        request = _uint(chunk["request_id"], positive=True, reason="RequestMismatch")
        _require(request not in seen, "DuplicateRequest")
        seen.add(request)
        n = _uint(chunk["valid_tokens"], 32, positive=True, reason="PanelCoverage")
        _require(_same(chunk["start_position"], start) and start + n <= end, "PositionConflict")
        for i, kind, block in _blocks(chunk["blocks"]):
            _expect(block, {"residual_adds": 2}, f"ResidualCount layer={i}")
            _expect(block, {"rope_start": None if kind == "conv" else start}, f"RoPEPosition layer={i}")
            data = _binary(block.get("taps"), n * _TAP_BYTES, "TapCoverage")
            expected = reference[i][start * _TAP_BYTES:(start + n) * _TAP_BYTES]
            if data != expected:
                offset = next(j for j, (a, b) in enumerate(zip(data, expected)) if a != b)
                p, lane = start + offset // _TAP_BYTES, offset // _F32.size % 2
                raise ValueError(f"LayerMismatch layer={i} position={p} channel={lane}")
        sizes.append(n)
        start += n
    _require(sizes and start == end, "PanelCoverage")
    return sizes


def _layout(cache, end):
    _record(cache, "CacheCoverage", {"next_position", "rotation", "layers"})
    _expect(cache, {"next_position": end}, "PositionConflict")
    rotation = _uint(cache["rotation"], 8, reason="RingCursor")
    layers = _array(cache["layers"], "LayerCoverage")
    _require(len(layers) == len(_LAYERS), "LayerCoverage")
    layout = []
    for i, (entry, kind) in enumerate(zip(layers, _LAYERS)):
        reason = f"CacheCoverage layer={i}"
        _record(entry, reason, {"layer", "next_position", "next_slot", "rows"})
        _expect(entry, {"layer": i, "next_position": end}, reason)
        count = min(end, _HISTORY if kind == "conv" else _WINDOW if kind == "sliding" else end)
        rows = _array(entry["rows"], reason)
        _require(len(rows) == count, reason)
        cursor = (end + rotation) % _WINDOW if kind == "sliding" else None
        _expect(entry, {"next_slot": cursor}, f"RingCursor layer={i}")
        # The compact export contains only occupied physical slots, in slot order.
        cut = cursor if kind == "sliding" and end + rotation >= _WINDOW else 0
        layout.append((rows, end - count, cut))
    return layout


def _at(layer, position):
    rows, oldest, cut = layer
    return rows[(position - oldest + cut) % len(rows)]


def _row(value, kind, position, reason, owner_error):
    fmt = _ROW[kind]
    raw = _binary(value, fmt.size, reason)
    owner, *words = fmt.unpack(raw)
    _require(owner == position, owner_error)
    _require(all(map(math.isfinite, words)), reason)
    return raw


def _cache(cache, end, reference=None, prior=None, steps=None):
    """Reconcile by absolute position, without sorting away bad slot ownership."""
    actual = _layout(cache, end)
    expected = _layout(reference, end) if reference is not None else None
    digest = hashlib.sha256(struct.pack("<I", end)) if expected else None
    for i, (kind, layer) in enumerate(zip(_LAYERS, actual)):
        rows, first, _ = layer
        reason = f"CacheCoverage layer={i}"
        owner_error = f"RingOwnership layer={i}" if kind == "sliding" else reason
        if digest:
            digest.update(struct.pack("<III", i, end, len(rows)))
        for p in range(first, end):
            value = _at(layer, p)
            raw = _row(value, kind, p, reason, owner_error)
            if expected:
                other = _at(expected[i], p)
                if value != other and raw != _row(other, kind, p, reason, owner_error):
                    raise ValueError(f"CacheMismatch layer={i} position={p}")
                digest.update(raw)
            # Reconcile retained rows with the prefix and all surviving appends,
            # not just the two final exports with one another.
            if prior and p < prior[0]:
                _require(value == _at(prior[1][i], p), "PrefixMismatch")
            elif steps is not None:
                j = p - prior[0]
                _require(value == steps[j]["appends"][i], f"DecodeState step={j}")
    return (end, actual), digest.hexdigest() if digest else None


def _decode(cpu, candidate, teachers, prior):
    if not teachers:
        _require(cpu is None and candidate is None, "DecodeCoverage")
        return None
    for decode in (cpu, candidate):
        _record(decode, "DecodeCoverage", {"steps", "final", "sampler_delta"})
        _require(len(_array(decode["steps"], "DecodeCoverage")) == len(teachers), "DecodeCoverage")
        _expect(decode, {"sampler_delta": 0}, "SamplerAdvanced")
    for j, (token, a, b) in enumerate(zip(teachers, cpu["steps"], candidate["steps"])):
        p = prior[0] + j
        reason = f"DecodeState step={j}"
        for step in (a, b):
            _record(step, "DecodeCoverage", {"device", "position", "token", "logits", "appends"})
            _expect(step, {"device": "cpu"}, "DecodeRoute")
            _expect(step, {"position": p}, f"DecodePosition step={j}")
            _expect(step, {"token": token}, f"TeacherMismatch step={j}")
            _require(len(_array(step["appends"], reason)) == len(_LAYERS), reason)
        _vector(a["logits"], b["logits"], p)
        for kind, left, right in zip(_LAYERS, a["appends"], b["appends"]):
            raw = _row(right, kind, p, reason, reason)
            _require(left == right or raw == _row(left, kind, p, reason, reason), reason)
    _, digest = _cache(candidate["final"], prior[0] + len(teachers), cpu["final"], prior, candidate["steps"])
    return digest


def _diagnostic(record):
    _expect(record, {"timed": False}, "TimedCapture")
    _expect(record, {"comparison": "fp32-bitwise", "window": _WINDOW, "history": _HISTORY}, "EvidenceMismatch")
    prefix = _uint(record.get("prefix"), 32, reason="PrefixMismatch")
    ids = _array(record.get("input_ids"), "InputBinding")
    end = len(ids)
    _require(prefix < end <= _CONTEXT, "PrefixMismatch")
    _tokens(ids, end, "InputBinding", 8)
    teachers = _array(record.get("teachers"), "DecodeCoverage")
    _require(len(teachers) in (0, 128) and end + len(teachers) <= _CONTEXT, "DecodeCoverage")
    _tokens(teachers, len(teachers), "DecodeCoverage", 8)
    initial = record.get("initial")
    prior = None
    if prefix:
        _expect(_record(initial, "PrefixMismatch"), {"next_position": prefix}, "PrefixMismatch")
        prior, _ = _cache(initial, prefix)
    else:
        _require(initial is None, "PrefixMismatch")
    fields = {"hidden", "logits", "cache", "decode"}
    cpu = _record(record.get("cpu"), "TapCoverage", fields | {"taps"})
    candidate = _record(record.get("candidate"), "PanelCoverage", fields | {"chunks"})
    sizes = _tap_slices(cpu, candidate["chunks"], prefix, end)
    _vector(cpu["hidden"], candidate["hidden"])
    _vector(cpu["logits"], candidate["logits"], end - 1)
    handoff, prefill = _cache(candidate["cache"], end, cpu["cache"], prior)
    final = _decode(cpu["decode"], candidate["decode"], teachers, handoff)
    position = end + len(teachers)
    return dict(_SYNTHETIC, layers=len(_LAYERS), prefix=prefix, chunks=sizes, prefill_position=end,
                decode_steps=len(teachers), final_position=position, oldest_ring_position=max(0, position - _WINDOW),
                logit_vectors=1 + len(teachers), sampler_delta=0, first_divergence=None, max_abs_error=0,
                prefill_sha256=prefill, decode_sha256=final)


# The public client request outlives transport attempts. Only a matching,
# successful completion can make an attempt eligible for acknowledgement.
def _completion(reply, request):
    _record(reply, "CompletionMismatch")
    _require(all(_same(reply.get(key), request[key]) for key in _TICKET), "StaleCompletion")
    _expect(reply, {"status": 0}, "ExecutionFailed")
    _expect(reply, {"failed_op": 0xffffffff, "end_position": request["start_position"] + request["valid_tokens"]},
            "CompletionMismatch")
    finite = _uint(reply.get("finite"), 1, reason="CompletionMismatch")
    return finite == 1


def _overwritten(start, end):
    # Half-open span of previously live slots endangered by this append.
    first = max(0, start - _WINDOW)
    stop = min(start, max(0, end - _WINDOW))
    if first == stop:
        return None
    lo = first % _WINDOW
    return [lo, lo + stop - first]


class _Transaction:
    def __init__(self, record):
        _expect(record, {"strategy": "private_append", "max_in_flight": 1}, "UnsafeRingOverwrite")
        self.requested = record.get("requested")
        _require(self.requested in (_GRAPH, "auto"), "UnapprovedRoute")
        initial = _record(record.get("initial"), "PrefixMismatch", {"position", "sequence_id", "sequence_no",
                          "generation", "epoch", "state_sha256", "sampler", "committed_ids"})
        for key in ("position", "sequence_id", "sequence_no", "generation", "epoch", "sampler"):
            _uint(initial[key], positive=key in ("epoch", "sequence_id"), reason="PrefixMismatch")
        self.prefix = initial["committed_ids"]
        _tokens(self.prefix, initial["position"], "PrefixMismatch")
        self.base = _digest(initial["state_sha256"], "PrefixMismatch")
        self.cursor = _Cursor(initial["position"], initial["sequence_id"], initial["sequence_no"], initial["generation"])
        self.epoch, self.sampler = initial["epoch"], initial["sampler"]
        self.session = self.arena = self.client = self.result = self.staged = None
        self.phase = "idle"
        self.report = dict(_SYNTHETIC, commits=0, samples=0, invocations=0, deduplicated=0, staged_layers=0,
                           quarantines=0, rebuilds=0, restarts=0, rejected_replies=0, denial=None,
                           fallback=None, reason=None, generation=initial["generation"])

    def _accept(self, event):
        _require(self.phase in ("idle", "rebuilt"), "MissingRebuild" if self.phase == "open" else "UncertainReplay")
        _expect(event, {"clone_bytes": 0}, "ContextClone")
        _expect(event, {"base_sha256": self.base}, "PrefixMismatch")
        req = _record(event.get("ticket"), "RequestMismatch", _REQUEST)
        if self.client is None:
            self.plan = _uint(req["plan_id"], positive=True, reason="RequestMismatch")
            self.session = _uint(req["session_id"], positive=True, reason="RequestMismatch")
            client_id = _uint(event.get("request_id"), positive=True, reason="RequestMismatch")
            self.client = dict(request_id=client_id, start_position=self.cursor.position, tokens=event.get("tokens"))
        _expect(event, self.client, "RequestConflict")
        self.cursor.admit(req, dict(epoch=self.epoch, session_id=self.session), self.plan, 0)
        _tokens(self.client["tokens"], req["valid_tokens"], "RequestConflict")
        self.end = self.cursor.position + req["valid_tokens"]
        self.ticket = req
        self.writes = []
        self.phase = "accepted"

    def _stage(self, event):
        _require(self.phase == "running", "StateCoverage")
        _expect(event, {"committed_sha256": self.base}, "RollbackMismatch")
        start = self.cursor.position
        changes = _array(event.get("writes"), "StateCoverage")
        _require(changes and len(self.writes) + len(changes) <= len(_LAYERS), "StateCoverage")
        for write in changes:
            i = len(self.writes)
            kind = _LAYERS[i]
            _record(write, "StateCoverage", {"layer", "target", "start_position", "end_position",
                                            "overwritten_slots", "bytes", "sha256"})
            _expect(write, {"target": "private"}, "UnsafeRingOverwrite")
            count = min(self.end, _HISTORY) if kind == "conv" else self.end - start
            _expect(write, {"layer": i, "start_position": start, "end_position": self.end,
                            "bytes": count * _ROW[kind].size}, "StateCoverage")
            slots = _overwritten(start, self.end) if kind == "sliding" else None
            _expect(write, {"overwritten_slots": slots}, "RingCoverage")
            _digest(write["sha256"], "StageMismatch")
            self.writes.append(write)
        self.report["staged_layers"] = len(self.writes)

    def _device(self, op, event):
        _expect(event, {"generation": self.cursor.generation}, "StaleGeneration")
        if op == "invoke":
            _require(self.phase == "accepted", "UncertainReplay")
            arena = _uint(event.get("arena"), positive=True, reason="UnsafeReuse")
            _require(self.arena is None or self.arena == arena, "UnsafeReuse")
            self.arena = arena
            self.report["invocations"] += 1
            self.phase = "running"
        elif op == "stage":
            self._stage(event)
        elif op == "last_write":
            _require(self.phase == "running" and len(self.writes) == len(_LAYERS), "StateCoverage")
            _expect(event, {"tensor": "last_hidden", "position": self.end - 1}, "StateCoverage")
            self.phase = "written"
        elif op == "fence":
            _require(self.phase == "written", "StateCoverage")
            _expect(event, {"pending_writes": 0}, "UndrainedWrites")
            self.phase = "fenced"
        else:  # device_done
            _require(self.phase == "fenced", "MissingFence")
            staged = _json_digest(self.writes)
            result = _digest(event.get("state_sha256"), "StageMismatch")
            _expect(event, {"staged_sha256": staged}, "StageMismatch")
            if self.result is not None:
                _require((self.result, self.staged) == (result, staged), "StageMismatch")
            self.result, self.staged = result, staged
            self.phase = "done"

    def _reply(self, event):
        reply = event.get("completion")
        if event.get("disposition") == "reject":
            _require(self.report["rebuilds"] and self.phase == "running", "StaleCompletion")
            _completion(reply, self.retired)
            self.report["rejected_replies"] += 1
            return
        _expect(event, {"disposition": "accept"}, "CompletionMismatch")
        _require(self.phase == "done", "StaleCompletion")
        if _completion(reply, self.ticket):
            self.phase = "replied"
        else:
            self.report["denial"] = "NonFinite"
            self.phase = "failed"

    def _abort(self, op, event):
        if op == "cancel":
            _require(self.phase in ("accepted", "running", "written", "fenced", "done", "uncertain"),
                     "StaleCancellation")
            _expect(event, {"cancel_token": self.ticket["cancel_token"]}, "StaleCancellation")
            self.report["denial"] = "Cancelled"
            if self.phase != "uncertain":
                self.phase = "draining" if self.phase in ("running", "written") else "failed"
        elif op == "drain":
            _require(self.phase == "draining", "UndrainedWrites")
            _expect(event, {"pending_writes": 0}, "UndrainedWrites")
            self.phase = "failed"
        else:  # discard
            _require(self.phase == "failed", "UndrainedWrites")
            _expect(event, {"position": self.cursor.position, "state_sha256": self.base,
                            "sampler": self.sampler}, "RollbackMismatch")
            self.phase = "discarded"

    def _recover(self, op, event):
        if op in ("response_lost", "process_restart"):
            _require(self.phase == "done", "UncertainReplay")
            if op == "process_restart":
                _expect(event, {"restored_request_id": self.client["request_id"]}, "RequestConflict")
                self.report["restarts"] += 1
            else:
                _expect(event, {"epoch": self.epoch}, "StaleEpoch")
            self.retired, self.loss = self.ticket, op
            self.phase = "uncertain"
        elif op == "quarantine":
            _require(self.phase == "uncertain", "MissingQuarantine")
            _expect(event, {"epoch": self.epoch, "arena": self.arena}, "MissingQuarantine")
            self.report["quarantines"] += 1
            self.phase = "quarantined"
        elif op == "invalidate":
            _require(self.phase == "quarantined", "MissingQuarantine")
            _expect(event, {"epoch": self.epoch}, "EpochStillLive")
            self.phase = "invalidated"
        elif op == "reset":
            _require(self.phase == "invalidated", "EpochStillLive")
            _expect(event, {"epoch": self.epoch, "quiesced": True}, "UnsafeReuse")
            self.phase = "reset"
        elif op == "open":
            _require(self.phase == "reset", "UnsafeReuse")
            epoch = _uint(event.get("epoch"), reason="StaleEpoch")
            session = _uint(event.get("session_id"), positive=True, reason="StaleEpoch")
            arena = _uint(event.get("arena"), positive=True, reason="UnsafeReuse")
            _require(epoch > self.epoch and session != self.session, "StaleEpoch")
            _require(arena != self.arena, "UnsafeReuse")
            self.epoch, self.session, self.arena = epoch, session, arena
            self.phase = "open"
        else:  # rebuild
            _require(self.phase == "open", "MissingRebuild")
            _expect(event, {"sampler": self.sampler}, "SamplerAdvanced")
            _expect(event, {"epoch": self.epoch, "from_position": 0, "position": self.cursor.position,
                            "tokens": self.prefix, "state_sha256": self.base}, "RebuildMismatch")
            generation = _uint(event.get("generation"), reason="StaleGeneration")
            _require(generation >= self.cursor.generation, "StaleGeneration")
            self.cursor.generation = self.report["generation"] = generation
            self.report["rebuilds"] += 1
            self.phase = "rebuilt"

    def _fallback(self, op, event):
        _require(self.requested == "auto", "ForcedFallback")
        _require(not self.report["denial"], "ExecutionAfterCancel")
        if op == "fallback":
            _require(self.phase == "rebuilt", "MissingRebuild")
            _expect(event, {"route": "cpu", "reason": self.loss, "state_sha256": self.base,
                            "sampler": self.sampler}, "DirtyFallback")
            self.report.update(fallback="cpu", reason=self.loss)
            self.phase = "fallback"
        else:  # cpu_prefill
            _require(self.phase == "fallback", "DirtyFallback")
            _expect(event, self.client, "RequestConflict")
            _expect(event, {"epoch": self.epoch, "fenced": True, "position": self.end,
                            "state_sha256": self.result}, "DirtyFallback")
            generation = _uint(event.get("generation"), reason="StaleGeneration")
            _require(generation > self.cursor.generation, "StaleGeneration")
            self.cursor.generation = generation
            self.logits = _digest(event.get("logits_sha256"), "HeadFailed")
            self.phase = "publishable"

    def _publish(self, op, event):
        if op == "head":
            _require(self.phase == "replied", "MissingCompletion")
            _expect(event, {"device": "cpu"}, "HeadRoute")
            if _uint(event.get("rc"), 32, reason="HeadFailed"):
                _expect(event, {"logits_sha256": None}, "HeadFailed")
                self.report["denial"] = "HeadFailed"
                self.phase = "failed"
            else:
                self.logits = _digest(event.get("logits_sha256"), "HeadFailed")
                self.phase = "headed"
        elif op == "ack":
            _require(self.phase == "headed" and _identical(event.get("ticket"), self.ticket), "AckMismatch")
            _expect(event, {"rc": 0}, "AckMismatch")
            self.phase = "publishable"
        elif op == "commit":
            _require(not self.report["commits"], "DuplicateCommit")
            _require(self.phase == "publishable", "MissingAck")
            _expect(event, {"request_id": self.client["request_id"], "position": self.end,
                            "generation": self.cursor.generation, "state_sha256": self.result,
                            "sampler": self.sampler}, "PublicationMismatch")
            self.cursor.publish(self.ticket)
            self.report.update(commits=1, generation=self.cursor.generation)
            self.phase = "committed"
        elif op == "sample":
            _require(not self.report["samples"], "DuplicateSample")
            _require(self.phase == "committed", "PublicationOrder")
            _expect(event, {"request_id": self.client["request_id"], "logits_sha256": self.logits,
                            "before": self.sampler, "after": self.sampler + 1}, "SamplerAdvanced")
            self.token = _uint(event.get("token"), 32, reason="SamplerAdvanced")
            _require(self.token < _VOCAB, "SamplerAdvanced")
            self.sampler += 1
            self.report["samples"] = 1
            self.phase = "sampled"
        else:  # lookup
            _require(self.phase == "sampled", "RequestConflict")
            _expect(event, self.client, "RequestConflict")
            _expect(event, {"token": self.token, "sampler": self.sampler, "state_sha256": self.result},
                    "RequestConflict")
            self.report["deduplicated"] += 1

    def replay(self, events):
        for event in _array(events, "IncompleteTrace"):
            op = _record(event, "IncompleteTrace").get("op")
            denial = self.report["denial"]
            if denial == "Cancelled":
                _require(op not in ("accept", "invoke"), "ExecutionAfterCancel")
                _require(op not in ("stage", "last_write"), "WriteAfterCancel")
                _require(op not in ("commit", "sample"), "PublicationAfterCancel")
            elif denial:
                _require(op == "discard", denial)
            if op == "accept":
                self._accept(event)
            elif op in ("invoke", "stage", "last_write", "fence", "device_done"):
                self._device(op, event)
            elif op == "reply":
                self._reply(event)
            elif op in ("cancel", "drain", "discard"):
                self._abort(op, event)
            elif op in ("response_lost", "process_restart", "quarantine", "invalidate", "reset", "open", "rebuild"):
                self._recover(op, event)
            elif op in ("fallback", "cpu_prefill"):
                self._fallback(op, event)
            elif op in ("head", "ack", "commit", "sample", "lookup"):
                self._publish(op, event)
            else:
                raise ValueError("IncompleteTrace")
        _require(self.phase in ("committed", "sampled", "discarded") or
                 (self.phase == "rebuilt" and self.report["denial"] == "Cancelled"), "IncompleteTrace")
        return dict(self.report, committed_position=self.cursor.position, sampler=self.sampler)


def validate_case(record):
    """Check an untimed differential or replay one synthetic client transaction."""
    _synthetic(record)
    if record.get("schema") == "h5.2i.diagnostic.v1":
        return _diagnostic(record)
    _expect(record, {"schema": "h5.2i.transaction.v1"}, "EvidenceMismatch")
    return _Transaction(record).replay(record.get("events"))


# Normalized backbone plan, not a C0 wire encoding. Bind the execution order
# below to the independently pinned mapping inventory, including tensor names.
_CONV = ("operator_rms", "shortconv.in_proj", "bx", "shortconv", "output_gate", "shortconv.out_proj",
         "post_rms", "operator_add")
_ATTN = ("operator_rms", "attn_q", "attn_k", "attn_v", "attn_gate", "q_rms", "k_rms", "rope", "append",
         "attention", "head_gate", "attn_output", "post_rms", "operator_add")
_FFN = ("ffn_norm", "ffn_gate", "ffn_up", "swiglu", "ffn_down", "post_ffn_norm", "residual_add")
_OPS = {"conv": _CONV + _FFN, "full": _ATTN + _FFN, "sliding": _ATTN + _FFN}
_NORMS = ("attn_norm", "post_attention_norm", "ffn_norm", "post_ffw_norm")
_MATRICES = dict(zip(TENSORS, _INVENTORY, strict=True))


def _weights():
    yield "output_norm.weight"
    yield "rope_freqs.weight"
    for i, kind in enumerate(_LAYERS):
        for name in _OPS[kind]:
            tensor = f"blk.{i}.{name}.weight"
            if tensor in _MATRICES:
                yield tensor
        extra = ("shortconv.conv",) if kind == "conv" else ("attn_q_norm", "attn_k_norm")
        for name in _NORMS + extra:
            yield f"blk.{i}.{name}.weight"


_WEIGHTS = list(_weights())
_PROJECTIONS = tuple(name for name in _WEIGHTS if name in _MATRICES)
_CALL_CLASS = {"negotiate": "setup", "register": "setup", "execute": "data", "ack": "ack",
               "close": "teardown", "projection": "data"}


def _route(record, n):
    route = _record(record.get("route"), "UntraceableRoute", {"requested", "selected", "reported", "reason",
                    "graph_opt_in", "graph_available", "hmx_enabled", "clean_state"})
    requested, selected, reason = route["requested"], route["selected"], route["reason"]
    _require(requested in ("cpu", _M6, _GRAPH, "auto") and selected in ("cpu", _M6, _GRAPH, None), "UnapprovedRoute")
    _require(route["reported"] == selected, "RouteMismatch")
    for flag in ("graph_opt_in", "graph_available", "hmx_enabled", "clean_state"):
        _require(type(route[flag]) is bool, "UntraceableRoute")
    if requested != "auto":
        _require(selected is None or selected == requested, "ForcedFallback")
    else:
        _require(_text(reason), "UntraceableRoute")
    _require(route["clean_state"], "DirtyFallback")
    audio = record.get("audio_span")
    if audio is not None:
        _require(len(_array(audio, "UnsupportedInput")) == 2 and all(type(x) is int for x in audio)
                 and 0 < audio[0] < audio[1] < n, "UnsupportedInput")
        _require(selected != _GRAPH, "UnsupportedInput")
    if selected == _GRAPH:
        _require(route["graph_opt_in"], "GraphNotEnabled")
        _require(n >= _MIN, "UnsupportedShape")
    if requested == "auto":
        if not route["hmx_enabled"]:
            expected = "cpu", "hmx_disabled"
        elif n < _MIN:
            expected = "cpu", "below_hmx_threshold"
        elif audio is not None:
            expected = _M6, "audio_incumbent"
        elif not route["graph_opt_in"]:
            expected = _M6, "graph_disabled"
        elif not route["graph_available"]:
            expected = _M6, "graph_unavailable"
        else:
            expected = _GRAPH, "eligible_text"
    elif requested == _GRAPH and audio is not None:
        expected = None, "UnsupportedInput"
    elif requested != "cpu" and n < _MIN:
        expected = None, "UnsupportedShape"
    elif ((requested != "cpu" and not route["hmx_enabled"]) or
          (requested == _GRAPH and not (route["graph_opt_in"] and route["graph_available"]))):
        expected = None, "CapabilityMismatch"
    else:
        expected = requested, None
    _require(selected == expected[0], "RouteMismatch")
    _require(reason == expected[1], "RouteReason")
    return selected, reason


def _chunks(selected, tokens, limit):
    if selected is None:
        return []
    if selected == "cpu":
        return [min(16, tokens - start) for start in range(0, tokens, 16)]
    if selected == _M6 or limit == _PANEL:
        return list(_panels(tokens))
    # A smaller negotiated cap must still leave each live tail HMX-eligible.
    sizes = []
    while tokens:
        n = min(tokens, limit)
        if 0 < tokens - n < _MIN:
            n = tokens - _MIN
        _require(n >= _MIN, "UnsupportedShape")
        sizes.append(n)
        tokens -= n
    return sizes


def _plan(record, limit):
    validations = _array(record.get("validations"), "PlanCount")
    _require(len(validations) == 1, "PlanCount")
    check = _record(validations[0], "PlanValidation", {"host_sha256", "dsp_sha256", "immutable", "host_rc",
                                                     "dsp_rc", "epoch", "call"})
    _expect(check, {"host_rc": 0, "dsp_rc": 0, "call": 2}, "PlanValidation")
    _expect(check, {"immutable": True}, "MutablePlan")
    epoch = _uint(check["epoch"], positive=True, reason="StaleGeneration")
    plan = _record(record.get("plan"), "PlanValidation", {"plan_id", "model_sha256", "packing_revision",
                                                         "max_tokens", "blocks", "weights", "final"})
    plan_id = _uint(plan["plan_id"], positive=True, reason="PlanValidation")
    _expect(plan, {"model_sha256": _MODEL["model_sha256"]}, "ModelMismatch")
    _expect(plan, {"packing_revision": 1, "max_tokens": limit, "final": "output_norm"}, "PlanValidation")
    for i, kind, block in _blocks(plan["blocks"]):
        _record(block, "PlanValidation", {"layer", "kind", "ops"})
        _require(tuple(_array(block["ops"], "PlanValidation")) == _OPS[kind], f"BoundaryOrder layer={i}")
    _require(plan["weights"] == _WEIGHTS, "WeightImport")
    digest = _json_digest(plan)
    _expect(check, {"host_sha256": digest, "dsp_sha256": digest}, "PlanDigest")
    imports = _array(record.get("imports"), "WeightImport")
    remaining = set(_WEIGHTS)
    _require(len(imports) == len(remaining), "WeightImport")
    for item in imports:
        _record(item, "WeightImport", {"tensor", "rights", "epoch", "call"})
        _expect(item, {"rights": "r"}, "MutableWeight")
        _expect(item, {"epoch": epoch}, "StaleGeneration")
        _expect(item, {"call": check["call"]}, "WeightImport")
        _require(_text(item["tensor"]) and item["tensor"] in remaining, "WeightImport")
        remaining.remove(item["tensor"])
    return plan_id, digest, epoch


def _calls(calls, turns, selected, projections):
    # Classify by physical operation, not by a possibly misleading log label.
    graph = selected == _GRAPH
    counts = dict.fromkeys(_CALL_CLASS.values(), 0)
    rpcs = 0
    for number, call in enumerate(_array(calls, "SubmissionMismatch"), 1):
        _record(call, "SubmissionMismatch", {"id", "op", "kind", "request_id", "tensor_arg_bytes",
                                             "packed_w_copy_bytes", "rc"})
        op = call["op"]
        if op == "projection":
            _require(selected == _M6, "ProjectionRPC")
            rpcs += 1
        request_id = None
        if not graph:
            _require(selected == _M6, "SubmissionMismatch")
            expected = "projection"
        elif number <= 2:
            expected = "negotiate" if number == 1 else "register"
        elif number <= 2 + 2 * len(turns):
            turn = turns[(number - 3) // 2]
            expected = "execute" if number % 2 else "ack"
            request_id = turn["request"]["request_id"]
            if expected == "execute":
                _expect(turn, {"dispatch": number}, "DispatchBinding")
        else:
            expected = "close"
        _expect(call, {"id": number, "op": expected, "kind": _CALL_CLASS[expected],
                       "request_id": request_id}, "SubmissionMismatch")
        _expect(call, {"rc": 0}, "DispatchStatus")
        _expect(call, {"tensor_arg_bytes": 0}, "StubPayload")
        _expect(call, {"packed_w_copy_bytes": 0}, "WarmWeightCopy")
        counts[_CALL_CLASS[op]] += 1
    _require(rpcs == (projections if selected == _M6 else 0), "ProjectionRPC")
    _require(len(calls) == (3 + 2 * len(turns) if graph else rpcs), "SubmissionMismatch")
    return counts, rpcs


def _controls(controls, selected, chunks):
    _require(len(controls) == len(_PROJECTIONS) * len(chunks), "PanelCoverage")
    body = dict(_ABI[selected], status=0, unlock_rc=0 if selected == _M6 else None)
    fields = body.keys() | {"dispatch", "tensor", "start_position", "valid_tokens"}
    index = start = 0
    for n in chunks:
        for tensor in _PROJECTIONS:
            control = _record(controls[index], "RouteMismatch", fields)
            index += 1
            _expect(control, body, "RouteMismatch")
            _expect(control, {"tensor": tensor, "start_position": start, "valid_tokens": n,
                              "dispatch": index if selected == _M6 else None}, "DispatchBinding")
        start += n


def _state_delta(delta, i, kind, request):
    _record(delta, "StateCoverage")
    start, n = request["start_position"], request["valid_tokens"]
    end = start + n
    _expect(delta, {"target": "private"}, "UnsafeRingOverwrite")
    _expect(delta, {"generation": request["generation"]}, "StaleGeneration")
    _expect(delta, {"position": end}, "StateCoverage")
    if kind == "conv":
        _expect(delta, {"history_bytes": _HISTORY * _WIDTH * 4}, "StateCoverage")
    else:
        _expect(delta, {"k_bytes": n * 512 * 4, "v_bytes": n * 512 * 4}, "StateCoverage")
        _expect(delta, {"rope_start": start}, f"RoPEPosition layer={i}")
        _expect(delta, {"next_slot": end % _WINDOW if kind == "sliding" else None}, f"RingCursor layer={i}")


def _operations(turn, request):
    dispatch, n = turn["dispatch"], request["valid_tokens"]
    for i, kind, block in _blocks(turn.get("layers")):
        reason = f"BoundaryOrder layer={i}"
        ops = _array(block.get("ops"), reason)
        _require(len(ops) == len(_OPS[kind]), reason)
        for op, name in zip(ops, _OPS[kind]):
            identifier = f"blk.{i}.{name}"
            _expect(_record(op, reason), {"op": name, "id": identifier}, reason)
            _expect(op, {"device": "cdsp"}, "RouteMismatch")
            _expect(op, {"dispatch": dispatch}, "DispatchBinding")
            _expect(op, {"status": 0}, "DispatchStatus")
            tensor = identifier + ".weight"
            if tensor in _MATRICES:
                m, k = _MATRICES[tensor]
                _expect(op, {"weight": tensor}, "WeightBinding")
                _expect(op, {"shape": [m, k, n], "checked": m * n}, "ProjectionShape")
                _expect(op, {"tag": "HMI1"}, "RouteMismatch")
        _state_delta(block.get("state"), i, kind, request)


def _bindings(turn, request, digest, final):
    n, dispatch = request["valid_tokens"], turn["dispatch"]
    inputs = _array(turn.get("inputs"), "InputBinding")
    _require(len(inputs) == 2, "InputBinding")
    embeddings, binding = inputs
    _require(_identical(embeddings, dict(role="embeddings", device="host", shape=[n, _WIDTH],
                                         bytes=n * _WIDTH * 4)), "InputBinding")
    _record(binding, "InputBinding", {"role", "epoch", "generation", "plan_sha256"})
    _expect(binding, {"epoch": request["epoch"], "generation": request["generation"]}, "StaleGeneration")
    _expect(binding, {"role": "bindings", "plan_sha256": digest}, "InputBinding")
    norm = _array(turn.get("norm"), "FinalNormCount")
    _require(len(norm) == int(final), "FinalNormCount")
    outputs = ["completion", "decode_state"]
    if final:
        _require(_identical(norm[0], dict(op="output_norm", device="cdsp", dispatch=dispatch,
                                         position=request["start_position"] + n - 1, width=_WIDTH)), "OutputPolicy")
        outputs.append("last_hidden")
    _require(turn.get("outputs") == outputs, "HostIntermediate")
    reply = turn.get("completion")
    _require(_completion(reply, request), "NonFinite")
    _expect(reply, {"output_bytes": _WIDTH * 4 if final else 0}, "OutputPolicy")


def _interval(span, reason, *, empty=False):
    _require(len(_array(span, reason)) == 2, reason)
    start, end = (_uint(t, reason=reason) for t in span)
    _require(start == end if empty else start < end, reason)
    return start, end


def _head(heads, n, window):
    _require(len(heads) == 1, "HeadCount")
    head = _record(heads[0], "OutputPolicy", {"device", "tensor", "shape", "position", "finite", "checked", "window_ns"})
    _expect(head, {"device": "cpu"}, "HeadRoute")
    _expect(head, {"tensor": "token_embd.weight", "shape": [_VOCAB, _WIDTH, 1], "position": n - 1,
                   "finite": True, "checked": _VOCAB}, "OutputPolicy")
    start, end = _interval(head["window_ns"], "TimingCoverage")
    _require(window[0] <= start and end <= window[1], "TimingCoverage")
    return start, end


def _handoff(turn, previous, head):
    fence, received, commit, ready = (_uint(turn.get(key), reason="HandoffTiming") for key in
                                      ("fence_ns", "received_ns", "commit_ns", "cpu_ready_ns"))
    convert = _interval(turn.get("convert_ns"), "HandoffTiming")
    acquire = _interval(turn.get("acquire_ns"), "HandoffTiming")
    _require(previous < fence <= received <= convert[0] and convert[1] <= acquire[0], "HandoffTiming")
    _require(received < turn["request"]["deadline_ns"], "DeadlineExceeded")
    _require(acquire[1] <= commit <= ready, "PublicationOrder")
    if head:
        _require(acquire[1] <= head[0] and head[1] <= commit, "PublicationOrder")
    return ready, convert[1] - convert[0], acquire[1] - acquire[0]


def _graph(record, chunks, window, head):
    plan, digest, epoch = _plan(record, record["max_tokens"])
    cursor = _Cursor(0)
    conversion = ownership = read_index = 0
    previous, reads = window[0], record["reads"]
    for index, (turn, n) in enumerate(zip(record["turns"], chunks)):
        final = index + 1 == len(chunks)
        _record(turn, "PanelCoverage")
        _expect(turn, {"dispatch": 3 + 2 * index}, "DispatchBinding")
        request = _record(turn.get("request"), "RequestMismatch", _REQUEST)
        if index == 0:
            session = dict(epoch=epoch, session_id=_uint(request["session_id"], positive=True, reason="RequestMismatch"))
        cursor.admit(request, session, plan, previous)
        _expect(request, {"valid_tokens": n}, "PanelCoverage")
        _bindings(turn, request, digest, final)
        _operations(turn, request)
        for role in turn["outputs"]:
            _require(read_index < len(reads) and _identical(reads[read_index], dict(dispatch=turn["dispatch"], role=role)),
                     "HostIntermediate")
            read_index += 1
        previous, converted, acquired = _handoff(turn, previous, head if final else None)
        conversion += converted
        ownership += acquired
        cursor.publish(request)
        _expect(turn, {"committed_position": cursor.position}, "PublicationMismatch")
    _require(read_index == len(reads), "HostIntermediate")
    _require(previous == window[1], "TimingCoverage")
    return conversion, ownership


def validate_executor_evidence(record):
    """Reconcile the normalized synthetic execution ledger, not a hardware capture."""
    _synthetic(record)
    _expect(record, {"schema": "h5.2i.executor.v1", "board_traffic": None, "measured_speedup": None}, "SyntheticEvidence")
    _expect(record, {"model_sha256": _MODEL["model_sha256"]}, "ModelMismatch")
    _expect(record, {"timed": True, "debug_taps": False}, "TimedCapture")
    _expect(record, {"dropped_events": 0, "truncated": False}, "IncompleteTrace")
    _expect(record, {"context_clone_bytes": 0}, "ContextClone")
    _expect(record, {"strategy": "private_append", "intermediates": "fp32", "explicit_dma": False,
                     "attention": "C2", "transport": "bounded_rpc"}, "RouteMismatch")
    _require(record.get("clock") == {"source": "CLOCK_MONOTONIC", "unit": "ns"}, "TimingCoverage")
    n = _uint(record.get("tokens"), 32, positive=True, reason="UnsupportedShape")
    _require(n <= _CONTEXT, "UnsupportedShape")
    _tokens(record.get("input_ids"), n, "InputBinding")
    limit = _uint(record.get("max_tokens"), 32, reason="UnsupportedShape")
    _require(_MIN <= limit <= _PANEL, "UnsupportedShape")
    selected, reason = _route(record, n)
    chunks = _chunks(selected, n, limit)
    graph = selected == _GRAPH
    turns = _array(record.get("turns"), "PanelCoverage")
    _require(len(turns) == (len(chunks) if graph else 0), "PanelCoverage")
    controls = _array(record.get("controls"), "RouteMismatch")
    heads = _array(record.get("heads"), "HeadCount")
    reads = _array(record.get("reads"), "HostIntermediate")
    partial = graph and n == 256 and len(chunks) > 1
    partial_reason = f"negotiated_max_tokens={limit}" if partial else None
    _expect(record, {"partial_reason": partial_reason}, "PartialReason")
    window = _interval(record.get("window_ns"), "TimingCoverage", empty=selected is None)
    elapsed = window[1] - window[0]
    conversion = ownership = 0
    if not graph:
        _require(not ({"plan", "imports", "validations"} & record.keys()), "PlanCount")
        _require(not reads, "HostIntermediate")
    if selected is None:
        _require(not controls and not heads, "ForcedFallback")
    else:
        head = _head(heads, n, window)
        if graph:
            _require(not controls, "ProjectionRPC")
            conversion, ownership = _graph(record, chunks, window, head)
        else:
            _controls(controls, selected, chunks)
    projections = len(_PROJECTIONS) * len(chunks)
    submissions, rpcs = _calls(record.get("calls"), turns, selected, projections)
    milestone = None
    if graph and n == 256:
        milestone = "PARTIAL" if partial else "ONE_SUBMISSION"
    return dict(_SYNTHETIC, board_traffic=None, measured_speedup=None, executed=selected, reason=reason,
                denial=reason if selected is None else None, milestone=milestone, partial_reason=partial_reason,
                plans=int(graph), imports=len(record["imports"]) if graph else 0, chunks=chunks,
                layers=len(_LAYERS) if selected else 0, logical_projections=projections,
                logical_macs=sum(chunks) * sum(m * k for m, k in _INVENTORY), submissions=submissions,
                projection_rpcs=rpcs, host_internal_bytes=0, warm_packed_w_copy_bytes=0,
                final_norms=sum(len(turn["norm"]) for turn in turns), heads=len(heads),
                committed_position=sum(chunks), conversion_ns=conversion, ownership_ns=ownership,
                window_ns=elapsed, synthetic_tokens_per_second=n * 1_000_000_000 // elapsed if elapsed else None)

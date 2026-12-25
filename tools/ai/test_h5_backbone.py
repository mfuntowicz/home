#!/usr/bin/env python3
"""H5.2I.RED: python3 -B tools/ai/test_h5_backbone.py -v

Offline contract for h5_backbone.py. validate_case(record) compares diagnostic
observations or replays a transaction, by schema. validate_executor_evidence
reconciles the separate timed-path ledger, including actual physical calls.
Both return the tested fields or raise ValueError with the exact fixture reason.

The tiny differential has 24 blocks, two live channels, one rotary pair, one
head and tied embeddings. It tests *composition*, not Q8_0 arithmetic. The
reference walks tokens with unbounded attention history. The candidate walks
layers within panels, evicts old rows and exports rotated physical rings. CPU
decode resumes from that export, never a copy of the reference's final state.
All stored words, logits (including near zero), carries, positions and counters
are exact: same arithmetic/reduction order, no new precision variant. No timed
run includes diagnostic taps. All observations are synthetic. GGUF/CPU parity,
actual DSP execution, recovery and performance remain BLOCKED.
"""

import hashlib
import json
import math
import struct
import unittest
from collections import Counter
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

if __package__:
    from . import test_h5_mapping as synthetic
    from .test_h5_epilogue import f32
else:
    import test_h5_mapping as synthetic
    from test_h5_epilogue import f32


HERE = Path(__file__).resolve().parent
CASES = synthetic.fixture("backbone_cases.json")
MISSING = "unsupported: tools/ai/h5_backbone.py missing"
LAYERS = CASES["layers"]
EMBEDDINGS = CASES["diagnostic"]["embeddings"]
PAIR = struct.Struct("<2f")
ROW = {"conv": struct.Struct("<I2f"), "full": struct.Struct("<I4f"), "sliding": struct.Struct("<I4f")}
GRAPH = "graph-sync-fp32"
M6 = "hmx-q8-method6"


def encoded(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def token_ids(n):
    # Fixed, non-constant teacher sequence, independent of all computed logits.
    return [(p * 37 + p // 7 + (p >> 4) ** 2) % len(EMBEDDINGS) for p in range(n)]


def rms(x, weight=1.0):
    scale = weight / math.sqrt((x[0] ** 2 + x[1] ** 2) / 2 + 1e-5)
    return f32(x[0] * scale), f32(x[1] * scale)


def add(x, y):
    return f32(x[0] + y[0]), f32(x[1] + y[1])


def rotate(pair, position):
    c, s = math.cos(position), math.sin(position)
    return f32(c * pair[0] - s * pair[1]), f32(s * pair[0] + c * pair[1])


def block(layer, p, hidden, past, bounded, fault=None):
    # Distinct sparse projections. One pair uses the first RoPE frequency
    # (1 radian/position) in both schedules. F/G/H own primitive-level parity.
    kind = LAYERS[layer]
    a, b = rms(hidden, 1 + layer / 64)
    if kind == "conv":
        bx = (f32((a + b / 2) * b), f32((b - a / 4) * a))
        row = (p, *bx)
        taps = CASES["diagnostic"]["taps"]
        samples = past[-6:] + [row]
        left, right = (sum(w * r[d] for w, r in zip(taps[-len(samples):], samples)) for d in (1, 2))
        projected = (b * right, -a * left)
    else:
        angle = p + int(fault == "shift_rope")
        q = rotate(rms((a, -b)), angle)
        k = rotate(rms((b, a / 2)), angle)
        row = (p, *k, f32(a - b / 4), f32(b + a / 2))
        visible = (past[-255:] if kind == "sliding" else past) + [row]
        scores = [(q[0] * r[1] + q[1] * r[2]) / math.sqrt(2) for r in visible]
        maximum = max(scores)
        weights = [math.exp(score - maximum) for score in scores]
        denominator = sum(weights) * (1 + math.exp(b - a))
        projected = tuple(sum(w * r[d] for w, r in zip(weights, visible)) / denominator for d in (4, 3))
    # The current row can participate in attention even if persistence fails.
    if fault != "drop_append":
        past.append(row)
        if bounded and kind != "full":
            del past[:-(6 if kind == "conv" else 256)]
    update = rms(projected, 0.25)
    residual = add(hidden, update)
    if fault == "double_add":
        residual = add(residual, update)
    u, v = rms(residual)
    gate, up = (u + v, u - v), (v, -u)
    z, t = (g * x / (1 + math.exp(-g)) for g, x in zip(gate, up))
    down = (t + z / 4, z - t / 2)
    return residual, add(residual, rms(down, (layer + 1) / 128))


def head(hidden):
    return [f32(a * hidden[0] + b * hidden[1]) for a, b in EMBEDDINGS]


def image(state, position, rotation=0):
    # Physical slots in increasing order. Each row includes its absolute owner;
    # values are NOT compared as an unordered bag or just at the newest slot.
    layers = []
    for i, (kind, rows) in enumerate(zip(LAYERS, state, strict=True)):
        live = rows[-6:] if kind == "conv" else rows[-256:] if kind == "sliding" else rows
        cursor = None
        if kind == "sliding":
            cursor = (position + rotation) % 256
            if len(live) == 256 and cursor:
                live = live[-cursor:] + live[:-cursor]
        layers.append(dict(layer=i, next_position=position, next_slot=cursor,
                           rows=[ROW[kind].pack(*row).hex() for row in live]))
    return dict(next_position=position, rotation=rotation, layers=layers)


def logical_rows(layer):
    rows = layer["rows"]
    cut = layer["next_slot"] if len(rows) == 256 else None
    return rows[cut:] + rows[:cut] if cut else rows


def canonical(cache):
    digest = hashlib.sha256(struct.pack("<I", cache["next_position"]))
    for layer in cache["layers"]:
        rows = logical_rows(layer)
        digest.update(struct.pack("<III", layer["layer"], layer["next_position"], len(rows)))
        digest.update(bytes.fromhex("".join(rows)))
    return digest.hexdigest()


def restore(cache):
    return [[ROW[kind].unpack(bytes.fromhex(row)) for row in logical_rows(layer)]
            for kind, layer in zip(LAYERS, cache["layers"], strict=True)]


def cpu_step(state, position, token, taps=None):
    x = EMBEDDINGS[token]
    for i, past in enumerate(state):
        residual, x = block(i, position, x, past, False)
        if taps is not None:
            taps[i].extend(PAIR.pack(*residual) + PAIR.pack(*x))
    return x


def decode(state, start, teachers):
    steps = []
    for p, token in enumerate(teachers, start):
        hidden = rms(cpu_step(state, p, token))
        appends = [ROW[kind].pack(*rows[-1]).hex() for kind, rows in zip(LAYERS, state, strict=True)]
        steps.append(dict(device="cpu", position=p, token=token, logits=head(hidden), appends=appends))
    return dict(steps=steps, final=image(state, start + len(teachers)), sampler_delta=0)


@lru_cache(maxsize=None)
def reference(end, steps):
    ids = token_ids(end + steps)
    state = [[] for _ in LAYERS]
    taps = [bytearray() for _ in LAYERS]
    for p, token in enumerate(ids[:end]):
        last = cpu_step(state, p, token, taps)
    hidden = rms(last)
    return dict(taps=[t.hex() for t in taps], hidden=hidden, logits=head(hidden), cache=image(state, end),
                decode=decode(state, end, ids[end:]) if steps else None)


def panel(state, ids, start, request_id, fault, target):
    x = [EMBEDDINGS[token] for token in ids]
    blocks = []
    for i, kind in enumerate(LAYERS):
        effect = fault if i == target else None
        if effect == "omit_layer":
            continue
        taps = bytearray()
        for j, hidden in enumerate(x):
            change = None if effect == "drop_append" and j != len(x) - 1 else effect
            r, x[j] = block(i, start + j, hidden, state[i], True, change)
            taps.extend(PAIR.pack(*r) + PAIR.pack(*x[j]))
        blocks.append(dict(layer=i, kind=kind, taps=taps.hex(), residual_adds=2 + int(effect == "double_add"),
                           rope_start=None if kind == "conv" else start + int(effect == "shift_rope")))
    return dict(request_id=request_id, start_position=start, valid_tokens=len(ids), blocks=blocks), x[-1]


@lru_cache(maxsize=None)
def diagnostic_bytes(workload, fault=None, target=None):
    spec = CASES["diagnostic"]["workloads"][workload]
    prefix, steps = spec["prefix"], spec["decode"]
    end = prefix + sum(spec["chunks"])
    ids = token_ids(end + steps)
    initial = reference(prefix, steps)["cache"] if prefix else None
    state = restore(initial) if initial else [[] for _ in LAYERS]
    chunks = []
    start = prefix
    for number, size in enumerate(spec["chunks"], 1):
        chunk, last = panel(state, ids[start:start + size], start, number, fault, target)
        chunks.append(chunk)
        start += size
    if fault == "repeat_chunk":
        chunks.append(chunks[-1])
    hidden = list(rms(last))
    if fault == "corrupt_hidden":
        hidden[-1] = f32(hidden[-1] + 0.25)
    cache = image(state, end, 17 if end >= 256 else 0)
    candidate = dict(chunks=chunks, hidden=hidden, logits=head(hidden), cache=cache,
                     decode=decode(restore(cache), end, ids[end:]) if steps else None)
    cpu = reference(end, steps)
    record = dict(CASES["diagnostic"]["record"], prefix=prefix, initial=initial, input_ids=ids[:end],
                  teachers=ids[end:], cpu=cpu, candidate=candidate)
    return encoded(record), canonical(cpu["cache"]), canonical(cpu["decode"]["final"]) if steps else None


def diagnostic_input(case):
    data, prefill, final = diagnostic_bytes(case.get("workload", "small"), case.get("fault"), case.get("layer"))
    record = json.loads(data)
    if "flip_tap" in case:
        layer, token, channel = case["flip_tap"]
        block_record = record["candidate"]["chunks"][0]["blocks"][layer]
        taps = bytearray.fromhex(block_record["taps"])
        taps[16 * token + 8 + 4 * channel] ^= 1
        block_record["taps"] = taps.hex()
    if "flip_append" in case:
        step, layer = case["flip_append"]
        appends = record["candidate"]["decode"]["steps"][step]["appends"]
        row = bytearray.fromhex(appends[layer])
        row[4] ^= 1
        appends[layer] = row.hex()
    if "flip" in case:
        when, layer, slot, byte = case["flip"]
        candidate = record["candidate"]
        cache = candidate["cache"] if when == "prefill" else candidate["decode"]["final"]
        rows = cache["layers"][layer]["rows"]
        row = bytearray.fromhex(rows[slot])
        row[byte] ^= 1
        rows[slot] = row.hex()
    return synthetic.apply_case(record, case), dict(prefill_sha256=prefill, decode_sha256=final)


def ticket(index, start, count, epoch=7):
    return dict(plan_id=42, session_id=epoch + 4, epoch=epoch, sequence_id=51, sequence_no=index,
                generation=epoch + index, request_id=99 + index + 2 * (epoch - 7), start_position=start,
                valid_tokens=count, cancel_token=87 + index + 2 * (epoch - 7), deadline_ns=1_000_000_000)


def completion(request):
    ids = ("plan_id", "session_id", "epoch", "sequence_id", "sequence_no", "generation", "request_id")
    return dict({key: request[key] for key in ids}, status=0, failed_op=0xffffffff, finite=1,
                end_position=request["start_position"] + request["valid_tokens"])


@lru_cache(maxsize=1)
def transaction_parts():
    # A nonempty committed prefix, then 129 writes across the oldest 129
    # sliding slots. Stable client request 700 is NOT the C0 transport ticket.
    before, after = reference(256, 128), reference(385, 128)
    base, result = canonical(before["cache"]), canonical(after["cache"])
    logits = hashlib.sha256(struct.pack(f"<{len(EMBEDDINGS)}f", *after["logits"])).hexdigest()
    ids = token_ids(385)
    initial = dict(position=256, sequence_no=1, generation=8, epoch=7, sampler=13, state_sha256=base,
                   sequence_id=51, committed_ids=ids[:256])
    client = dict(request_id=700, start_position=256, tokens=ids[256:])
    parts = dict(cancel=dict(op="cancel", cancel_token=89), drain=dict(op="drain", pending_writes=0),
                 discard=dict(op="discard", position=256, state_sha256=base, sampler=13),
                 lost=dict(op="response_lost", epoch=7), restart=dict(op="process_restart", restored_request_id=700),
                 quarantine=dict(op="quarantine", epoch=7, arena=70), invalidate=dict(op="invalidate", epoch=7),
                 reset=dict(op="reset", epoch=7, quiesced=True), fresh=dict(op="open", epoch=8, session_id=12, arena=71),
                 rebuild=dict(op="rebuild", epoch=8, from_position=0, tokens=ids[:256], position=256,
                              state_sha256=base, generation=9, sampler=13),
                 stale=dict(op="reply", completion=completion(ticket(2, 256, 129)), disposition="reject"),
                 lookup=dict(client, op="lookup", token=3, sampler=14, state_sha256=result),
                 fallback=dict(op="fallback", route="cpu", reason="response_lost", state_sha256=base, sampler=13),
                 cpu=dict(op="cpu_prefill", request_id=700, start_position=256, tokens=ids[256:],
                          epoch=8, generation=10, position=385, state_sha256=result, logits_sha256=logits, fenced=True))
    writes = []
    for i, layer in enumerate(after["cache"]["layers"]):
        rows = logical_rows(layer)
        delta = rows[-6:] if LAYERS[i] == "conv" else rows[-129:]
        payload = bytes.fromhex("".join(delta))
        writes.append(dict(layer=i, target="private", start_position=256, end_position=385,
                           overwritten_slots=[0, 129] if LAYERS[i] == "sliding" else None,
                           bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest()))
    staged = hashlib.sha256(encoded(writes)).hexdigest()
    for suffix, epoch in (("", 7), ("2", 8)):
        request = ticket(2, 256, 129, epoch)
        generation = request["generation"]
        parts["accept" + suffix] = dict(client, op="accept", ticket=request, base_sha256=base, clone_bytes=0)
        parts["invoke" + suffix] = dict(op="invoke", generation=generation, arena=70 + epoch - 7)
        for name, changes in (("front", writes[:12]), ("back", writes[12:])):
            parts[name + suffix] = dict(op="stage", generation=generation, writes=changes, committed_sha256=base)
        parts["last" + suffix] = dict(op="last_write", generation=generation, tensor="last_hidden", position=384)
        parts["fence" + suffix] = dict(op="fence", generation=generation, pending_writes=0)
        parts["done" + suffix] = dict(op="device_done", generation=generation, state_sha256=result, staged_sha256=staged)
        parts["reply" + suffix] = dict(op="reply", completion=completion(request), disposition="accept")
        parts["head" + suffix] = dict(op="head", device="cpu", rc=0, logits_sha256=logits)
        parts["ack" + suffix] = dict(op="ack", ticket=request, rc=0)
        parts["commit" + suffix] = dict(op="commit", request_id=700, position=385, generation=generation,
                                       state_sha256=result, sampler=13)
    parts["nonfinite"] = deepcopy(parts["reply"])
    parts["nonfinite"]["completion"]["finite"] = 0
    parts["head_failed"] = dict(op="head", device="cpu", rc=1, logits_sha256=None)
    parts["sample"] = dict(op="sample", request_id=700, logits_sha256=logits, token=3, before=13, after=14)
    return initial, parts


def transaction_input(case):
    group = CASES["transaction"]
    spec = group["paths"][case["path"]]
    initial, parts = transaction_parts()
    names = [name for section in spec["sections"] for name in group["sections"][section]]
    if "omit" in case:
        names.remove(case["omit"])
    if "after" in case:
        anchor, item = case["after"]
        names.insert(names.index(anchor) + 1, item)
    # Named edits keep lifecycle controls independent of event indices. Decode
    # separately even when two events have the same underlying ticket or IDs.
    events = synthetic.apply_case(json.loads(encoded({name: parts[name] for name in names})), case)
    record = dict(group["record"], requested=spec.get("requested", GRAPH), initial=deepcopy(initial),
                  events=[deepcopy(events[name]) for name in names])
    return record, {}


def block_operations(layer):
    group = CASES["executor"]
    branch = "conv" if LAYERS[layer] == "conv" else "attention"
    return group[branch] + group["ffn"]


def plan_record(limit):
    group = CASES["executor"]
    weights = ["output_norm.weight", "rope_freqs.weight"]
    blocks = []
    for i, kind in enumerate(LAYERS):
        ops = block_operations(i)
        blocks.append(dict(layer=i, kind=kind, ops=ops))
        names = [op for op in ops if op in group["matrices"]] + group["norms"]
        names += ["shortconv.conv"] if kind == "conv" else ["attn_q_norm", "attn_k_norm"]
        weights.extend(f"blk.{i}.{name}.weight" for name in names)
    return dict(plan_id=42, model_sha256=synthetic.BASELINE["settings"]["model_sha256"], packing_revision=1,
                max_tokens=limit, blocks=blocks, weights=weights, final="output_norm")


def graph_turn(index, request, dispatch, digest, final):
    start, n = request["start_position"], request["valid_tokens"]
    layers = []
    for i, kind in enumerate(LAYERS):
        ops = []
        for name in block_operations(i):
            op = dict(op=name, id=f"blk.{i}.{name}", dispatch=dispatch, device="cdsp", status=0)
            if name in CASES["executor"]["matrices"]:
                m, k = CASES["executor"]["matrices"][name]
                op.update(weight=op["id"] + ".weight", tag="HMI1", shape=[m, k, n], checked=m * n)
            ops.append(op)
        update = dict(target="private", position=start + n, generation=request["generation"])
        if kind == "conv":
            update.update(history_bytes=6 * 2048 * 4)
        else:
            update.update(k_bytes=n * 512 * 4, v_bytes=n * 512 * 4, rope_start=start,
                          next_slot=(start + n) % 256 if kind == "sliding" else None)
        layers.append(dict(layer=i, kind=kind, ops=ops, state=update))
    inputs = [dict(role="embeddings", device="host", shape=[n, 2048], bytes=n * 8192),
              dict(role="bindings", generation=request["generation"], epoch=request["epoch"], plan_sha256=digest)]
    outputs = ["completion", "decode_state"]
    norm = []
    if final:
        norm.append(dict(op="output_norm", device="cdsp", dispatch=dispatch, position=start + n - 1, width=2048))
        outputs.append("last_hidden")
    base = index * 100_000_000
    reply = dict(completion(request), output_bytes=8192 if final else 0)
    return dict(request=request, dispatch=dispatch, inputs=inputs, outputs=outputs, layers=layers, norm=norm,
                completion=reply, fence_ns=base + 80_000_000, received_ns=base + 81_000_000,
                convert_ns=[base + 81_000_000, base + 83_000_000], acquire_ns=[base + 83_000_000, base + 84_000_000],
                commit_ns=base + 99_000_000, committed_position=start + n, cpu_ready_ns=base + 100_000_000)


@lru_cache(maxsize=None)
def executor_bytes(workload):
    group = CASES["executor"]
    spec = group["workloads"][workload]
    record = deepcopy(group["record"])
    route = record["route"]
    route.update(spec.get("route", {}))
    selected = route["selected"]
    n = spec["tokens"]
    chunks = spec.get("chunks", [n])
    if selected == "cpu":
        chunks = [min(16, n - i) for i in range(0, n, 16)]
    if selected is None:
        chunks = []
    record.update(tokens=n, input_ids=token_ids(n), audio_span=spec.get("audio_span"),
                  model_sha256=synthetic.BASELINE["settings"]["model_sha256"],
                  max_tokens=spec.get("limit", 512), partial_reason=spec.get("partial_reason"),
                  window_ns=[0, len(chunks) * 100_000_000], calls=[], turns=[], controls=[], heads=[], reads=[])

    def call(op, kind, request_id=None):
        calls = record["calls"]
        calls.append(dict(id=len(calls) + 1, op=op, kind=kind, request_id=request_id, tensor_arg_bytes=0,
                          packed_w_copy_bytes=0, rc=0))
        return len(calls)

    if selected == GRAPH:
        plan = plan_record(record["max_tokens"])
        digest = hashlib.sha256(encoded(plan)).hexdigest()
        call("negotiate", "setup")
        register = call("register", "setup")
        imports = [dict(tensor=name, rights="r", epoch=7, call=register) for name in plan["weights"]]
        record.update(plan=plan, imports=imports, validations=[dict(host_sha256=digest, dsp_sha256=digest,
                      immutable=True, host_rc=0, dsp_rc=0, epoch=7, call=register)])
    start = 0
    for index, count in enumerate(chunks):
        if selected == GRAPH:
            request = ticket(index + 1, start, count)
            dispatch = call("execute", "data", request["request_id"])
            turn = graph_turn(index, request, dispatch, digest, start + count == n)
            record["turns"].append(turn)
            record["reads"].extend(dict(dispatch=dispatch, role=role) for role in turn["outputs"])
            call("ack", "ack", request["request_id"])
        else:
            body = synthetic.BASELINE["routes"]["m6" if selected == M6 else "cpu"]["body"]
            for i in range(24):
                for name in block_operations(i):
                    if name not in group["matrices"]:
                        continue
                    dispatch = call("projection", "data") if selected == M6 else None
                    record["controls"].append(dict(body, dispatch=dispatch, tensor=f"blk.{i}.{name}.weight",
                                                   start_position=start, valid_tokens=count))
        start += count
    if selected == GRAPH:
        call("close", "teardown")
    if selected:
        end = record["window_ns"][1]
        record["heads"].append(dict(device="cpu", tensor="token_embd.weight", shape=[128000, 2048, 1],
                                    position=n - 1, finite=True, checked=128000, window_ns=[end - 15_000_000, end - 2_000_000]))
    return encoded(record)


def executor_input(case):
    record = json.loads(executor_bytes(case.get("workload", "primary")))
    if "duplicate" in case:
        field, index = case["duplicate"]
        record[field].append(deepcopy(record[field][index]))
    if "extra_read" in case:
        record["reads"].append(dict(dispatch=3, role=case["extra_read"]))
    if "extra_call" in case:
        calls = record["calls"]
        calls.insert(-1, dict(calls[3], op=case["extra_call"]))
        calls[-1]["id"] += 1
        calls[-2]["id"] += 1
    return synthetic.apply_case(record, case), {}


class H5BackboneTests(unittest.TestCase):
    def test_counterfactuals_reach_real_differential_boundaries(self):
        # Exercise six distinct faults without the future validator. In
        # particular, missing persistence and replay need not perturb logits.
        cases = {c["fault"]: c for c in CASES["diagnostic"]["invalid"] if "fault" in c}
        good = diagnostic_input({})[0]["candidate"]
        for fault in ("omit_layer", "double_add", "shift_rope", "drop_append", "corrupt_hidden", "repeat_chunk"):
            with self.subTest(fault=fault):
                case = cases[fault]
                record, _ = diagnostic_input(case)
                candidate = record["candidate"]
                layer = case.get("layer")
                blocks = candidate["chunks"][0]["blocks"]
                if fault == "omit_layer":
                    self.assertNotIn(layer, [b["layer"] for b in blocks])
                    self.assertNotEqual(candidate["hidden"], good["hidden"])
                elif fault == "double_add":
                    self.assertNotEqual(blocks[layer]["taps"], record["cpu"]["taps"][layer])
                    self.assertNotEqual(candidate["hidden"], good["hidden"])
                elif fault == "shift_rope":
                    self.assertNotEqual(candidate["cache"]["layers"][layer]["rows"][0],
                                        good["cache"]["layers"][layer]["rows"][0])
                elif fault == "drop_append":
                    self.assertEqual(candidate["logits"], good["logits"])
                    self.assertEqual(candidate["cache"]["layers"][layer]["rows"],
                                     good["cache"]["layers"][layer]["rows"][:-1])
                elif fault == "corrupt_hidden":
                    self.assertEqual(candidate["cache"], good["cache"])
                    self.assertNotEqual(candidate["logits"], good["logits"])
                else:
                    self.assertEqual(candidate["chunks"], good["chunks"] * 2)
                    self.assertEqual(candidate["logits"], good["logits"])

    def test_complete_logical_state_and_all_teacher_forced_logits(self):
        for name in CASES["diagnostic"]["workloads"]:
            with self.subTest(workload=name):
                record, hashes = diagnostic_input({"workload": name})
                cpu, candidate = record["cpu"], record["candidate"]
                for chunk in candidate["chunks"]:
                    begin = chunk["start_position"] * 32  # two FP32 pairs, hex
                    end = begin + chunk["valid_tokens"] * 32
                    for i, block_record in enumerate(chunk["blocks"]):
                        self.assertEqual(block_record["taps"], cpu["taps"][i][begin:end])
                self.assertEqual(candidate["hidden"], cpu["hidden"])
                self.assertEqual(candidate["logits"], cpu["logits"])
                self.assertEqual(canonical(candidate["cache"]), hashes["prefill_sha256"])
                if record["teachers"]:
                    self.assertNotEqual(candidate["cache"]["layers"][4], cpu["cache"]["layers"][4])
                    self.assertEqual(len(candidate["decode"]["steps"]), 128)
                    self.assertEqual(candidate["decode"], cpu["decode"])
                    self.assertEqual(canonical(candidate["decode"]["final"]), hashes["decode_sha256"])

    def test_inventory_matches_pinned_h51_before_dispatch(self):
        record = executor_input({})[0]
        layers = record["turns"][0]["layers"]
        self.assertEqual([[l["layer"], l["kind"]] for l in layers if l["kind"] != "conv"],
                         synthetic.fixture("attention_cases.json")["executor"]["layers"])
        shapes = Counter(tuple(op["shape"]) for layer in layers for op in layer["ops"] if "shape" in op)
        self.assertEqual(shapes, Counter((r["m"], r["k"], 256) for r in synthetic.INVENTORY))
        self.assertEqual(sum(m * k * n * count for (m, k, n), count in shapes.items()), 375365042176)

    def check_cases(self, group, api, prepare):
        validate = None
        if (HERE / "h5_backbone.py").is_file():
            if __package__:
                from . import h5_backbone
            else:
                import h5_backbone
            validate = getattr(h5_backbone, api)
        for case in group["valid"] + group["invalid"]:
            with self.subTest(case=case["case"]):
                record, derived = prepare(case)
                if validate is None:
                    continue  # Exercise every mutation path before reporting RED.
                if "error" in case:
                    with self.assertRaises(ValueError) as result:
                        validate(record)
                    self.assertEqual(str(result.exception), case["error"])
                else:
                    report = validate(record)
                    for key, expected in (case["expect"] | derived).items():
                        self.assertEqual(encoded(report[key]), encoded(expected), key)
        if validate is None:
            self.fail(MISSING)

    def test_differential_and_decode_handoff(self):
        self.check_cases(CASES["diagnostic"], "validate_case", diagnostic_input)

    def test_transactional_publication_and_recovery(self):
        self.check_cases(CASES["transaction"], "validate_case", transaction_input)

    def test_one_submission_routes_and_timing(self):
        self.check_cases(CASES["executor"], "validate_executor_evidence", executor_input)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""H5.2G.RED: python3 -B tools/ai/test_h5_attention.py -v

Offline contract for h5_attention.py. validate_case(record) checks post-RoPE
FP32 observations, append/commit history and complete physical cache images.
Return dense FP64 rows in sample order (never provided as an input), plus the
fixture report fields. The dense oracle uses neither the ring nor tile order.
The separate CPU-shaped witness appends sequentially, normalizes before PV
and reads physical slots. Explicit diagnostic masks extend the CPU witness
per C1/C2; an empty row is EmptyMask, not a row of zeros.

validate_executor_evidence(record) reconciles two matched, synchronous graph
runs, sampled layer tensors and separate boundary-block diagnostics. Method
numbers identify source primitives, NOT extra RPCs. The frozen base is C2;
C3.HVX is pipelined, C3.FP16 changes arithmetic, C3.INT needs its own scales.
Both APIs raise ValueError with the exact fixture reason on bad evidence.

Dense absolute tolerance 2e-11; FP32 values/states 1e-5 + 1e-4*abs(reference).
Layer cosine >= .999 and relative L2 <= .02; zero/near-zero absolute 1e-5.
Cache copies, carries, replays, guards, indices and counters are exact. Output
error is vs dense, first divergence [absolute position, flattened lane].
All observations are synthetic. These tests cannot authenticate CPU/Q8_0
captures, plan registration, DSP execution, resource safety or timing. Actual
pinned CPU tensor/cache and board comparisons remain BLOCKED, never promoted.
"""

import hashlib
import json
import math
import struct
import unittest
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

if __package__:
    from . import test_h5_mapping as synthetic
else:
    import test_h5_mapping as synthetic


HERE = Path(__file__).resolve().parent
CASES = synthetic.fixture("attention_cases.json")
MISSING = "unsupported: tools/ai/h5_attention.py missing"
FLOAT = struct.Struct("<f")


def f32(x):
    return FLOAT.unpack(FLOAT.pack(x))[0]


def dense(record, row, stop=None):
    """One direct two-pass softmax per head. Recompute prefixes from scratch."""
    heads, groups, dim = record["shape"]
    position, allow = row["position"], row["allow"]
    first = record["first_key"]
    oldest = max(0, position + 1 - record["window"]) if record["window"] else 0
    if oldest < first or position >= first + len(record["keys"]):
        raise ValueError("PositionUnavailable")
    indices = [p - first for p in range(oldest, position + 1)
               if (stop is None or p < stop) and (allow is None or p in allow)]
    if not indices:
        if stop is None:
            raise ValueError("EmptyMask")
        return [], dict(maximum=0.0, mass=0.0, numerator=0.0)

    output = []
    for head in range(heads):
        base = head // (heads // groups) * dim
        q = row["query"][head * dim:(head + 1) * dim]
        scores = [record["scale"] * math.fsum(x * record["keys"][i][base + d] for d, x in enumerate(q))
                  for i in indices]
        maximum = max(scores)
        weights = [math.exp(score - maximum) for score in scores]
        mass = math.fsum(weights)
        for d in range(dim):
            value = math.fsum(w * record["values"][i][base + d] for i, w in zip(indices, weights))
            if not head and not d:
                state = dict(maximum=maximum, mass=mass, numerator=value)
            output.append(value / mass)
    return output, state


def vectors(pattern, role, position, heads, dim):
    if pattern == "positions":
        return [float(position if role == "v" else 0)]
    if pattern == "rise":
        # Only the allow-listed keys may participate. Masked scores dominate
        # all legitimate maxima. Key 65 is also in row zero's causal future.
        if role == "q":
            return [1.0]
        score, value = {0: (-2, 1), 31: (-2, 3), 32: (-1, 4), 63: (-1, 6),
                        64: (0, 9), 65: (10, -9), 66: (-10, 7)}.get(position, (100, 1000))
        return [float(score if role == "k" else value)]
    # Dyadic operands: no rounding ambiguity between input generation and
    # widening. Exercise nonuniform Q within a group as well as across groups.
    a, b, c = {"q": (17, 7, 11), "k": (11, 5, 23), "v": (7, 19, 13)}[role]
    result = [((a * position + b * d + c * h + (d * position) % 13) % 31 - 15) / 16
              for h in range(heads) for d in range(dim)]
    if pattern == "heads" and role == "v":
        result[::dim] = [11.0, -23.0, 37.0, 91.0]
    return result


def plane_hash(rows, width):
    pack = struct.Struct(f"<{width}f").pack
    digest = hashlib.sha256()
    for row in rows:
        digest.update(pack(*row))
    return digest.hexdigest()


def cpu_witness(record):
    """Synthetic reference-shaped readback, not a captured Zig execution."""
    heads, groups, dim = record["shape"]
    capacity = record["capacity"]
    k_slots, v_slots = ([[0.0] * (groups * dim)] * capacity for _ in range(2))
    positions = {r["position"]: r for r in record["rows"]}
    output = []
    for p, (k, v) in enumerate(zip(record["keys"], record["values"]), record["first_key"]):
        k_slots[p % capacity], v_slots[p % capacity] = k, v
        if p not in positions:
            continue
        row = positions[p]
        begin = max(0, p - (record["window"] or capacity) + 1)
        slots = [j % capacity for j in range(begin, p + 1) if row["allow"] is None or j in row["allow"]]
        y = []
        for group in range(groups):
            offset = group * dim
            for lane in range(heads // groups):
                start = (group * (heads // groups) + lane) * dim
                scores = [f32(record["scale"] * sum(row["query"][start + d] * k_slots[s][offset + d]
                                                   for d in range(dim))) for s in slots]
                peak = max(scores)
                unnormalized = [f32(math.exp(f32(x - peak))) for x in scores]
                total = f32(sum(unnormalized))
                probs = [f32(x / total) for x in unnormalized]
                for d in range(dim):
                    y.append(f32(sum(prob * v_slots[s][offset + d] for prob, s in zip(probs, slots))))
        output.append(y)
    end = record["first_key"] + len(record["keys"])
    cache = dict(next_position=end, k=plane_hash(k_slots, groups * dim), v=plane_hash(v_slots, groups * dim))
    return dict(kind="synthetic", output=output, cache=cache)


def cache_image(record, end, flip=None):
    # Directly select the newest owner of each physical slot, independently
    # of the CPU append loop. A failed append must preserve even the oldest KV.
    capacity = record["capacity"]
    _, groups, dim = record["shape"]
    width = groups * dim
    zero = [0.0] * width

    def slots(plane, source):
        for slot in range(capacity):
            p = end - 1 - ((end - 1 - slot) % capacity)
            row = zero if p < 0 else source[p - record["first_key"]]
            if flip and flip["plane"] == plane and flip["slot"] == slot:
                row = row.copy()
                last = bytearray(FLOAT.pack(row[-1]))
                last[0] ^= 1
                row[-1] = FLOAT.unpack(last)[0]
            yield row

    return dict(next_position=end, k=plane_hash(slots("k", record["keys"]), width),
                v=plane_hash(slots("v", record["values"]), width))


def state_trace(record):
    tiles = []
    for start in range(record["first_key"], record["first_key"] + len(record["keys"]), 32):
        masks, states = [], []
        for row in record["rows"]:
            masks.append(sum(1 << (p - start) for p in row["allow"]
                             if start <= p < start + 32 and p <= row["position"]))
            _, prefix = dense(record, row, start + 32)
            states.append({key: f32(x) for key, x in prefix.items()})
        if any(masks):
            tiles.append(dict(first=start, masks=masks, states=states))
    return tiles


def attempt(record, start, n, outputs, stop=None):
    index = len(record["turns"])
    ids = dict(session_id=11, epoch=7, plan_id=42, sequence_id=51, sequence_no=index + 1,
               generation=8 + index, request_id=100 + index)
    request = dict(ids, start_position=start, valid_tokens=n, cancel_token=88 + index, deadline_ns=500000000)
    events = [dict(op="stage_k" if i % 2 == 0 else "stage_v", position=start + i // 2)
              for i in range(2 * n if stop is None else stop)]
    if stop is not None:
        events.append(dict(op="cancel", token=request["cancel_token"]))
    events.extend([dict(op="drain"), dict(op="commit" if stop is None else "discard")])
    end = start + n if stop is None else start
    completion = dict(ids, end_position=end, status="ok" if stop is None else "Cancelled", finite=1)
    output = [[f32(x) for x in y] for p, y in outputs.items() if start <= p < end]
    return dict(request=request, events=events, completion=completion, output=output,
                repeat=[y.copy() for y in output], cache=cache_image(record, end))


def mutate(record, case):
    if "nonfinite" in case:
        synthetic.apply_case(record, {"set": {case["nonfinite"]: math.inf}})
    return synthetic.apply_case(record, case)


def case_input(case):
    group = CASES["case"]
    spec = group["inputs"][case["input"]]
    record = deepcopy(group["record"])
    for key in ("shape", "window", "prefix", "scale"):
        if key in spec:
            record[key] = deepcopy(spec[key])
    prefix = record["prefix"]
    end = prefix + sum(spec["chunks"])
    capacity = record["capacity"] = record["window"] or end
    first = record["first_key"] = max(0, prefix - capacity)
    heads, groups, dim = record["shape"]
    pattern = spec["pattern"]
    for field, role in (("keys", "k"), ("values", "v")):
        record[field] = [vectors(pattern, role, p, groups, dim) for p in range(first, end)]
    record["rows"] = [dict(position=p, query=vectors(pattern, "q", p, heads, dim),
                           allow=spec["allow"][i].copy() if "allow" in spec else None)
                      for i, p in enumerate(spec.get("samples", range(prefix, end)))]
    outputs = {r["position"]: dense(record, r)[0] for r in record["rows"]}
    record["cpu"] = cpu_witness(record)
    record["tiles"] = state_trace(record) if spec.get("trace") else []
    record["initial_cache"] = cache_image(record, prefix)
    turns = record["turns"] = []
    start = prefix
    for n in spec["chunks"]:
        if not turns and "cancel_after_planes" in spec:
            turns.append(attempt(record, start, n, outputs, spec["cancel_after_planes"]))
        turns.append(attempt(record, start, n, outputs))
        start += n
    if "flip" in case:
        fault = case["flip"]
        target = record["cpu"] if fault["target"] == "cpu" else turns[fault["target"]]
        target["cache"] = cache_image(record, target["cache"]["next_position"], fault)
    if "duplicate_commit" in case:
        events = turns[case["duplicate_commit"]]["events"]
        events.append(events[-1].copy())
    return mutate(record, case), list(outputs.values())


def signal(layer, width, salt):
    return [((layer * 17 + 3 * salt + i * (2 * salt + 1)) % 47 - 23) / 16 for i in range(width)]


def rms(values, weights):
    scale = 1 / math.sqrt(math.fsum(x * x for x in values) / len(values) + 1e-5)
    return [f32(x * scale * w) for x, w in zip(values, weights)]


def rotate(values, position, kind):
    # Both schedules have 64 split-half pairs, including the identity tail.
    result = values.copy()
    for pair in range(32 if kind == "full" else 64):
        angle = position * (1000000 if kind == "full" else 10000) ** (-pair / 64)
        c, s = f32(math.cos(angle)), f32(math.sin(angle))
        a, b = values[pair], values[pair + 64]
        result[pair] = f32(f32(a * c) - f32(b * s))
        result[pair + 64] = f32(f32(a * s) + f32(b * c))
    return result


def layer_sample(index, kind):
    # Sampled projection outputs are independent synthetic stimuli, not a
    # weight generator or an assertion that any model projection actually ran.
    hidden, operator_weight = signal(index, 2048, 1), signal(index, 2048, 2)
    normalized = rms(hidden, operator_weight)
    logits = [((index + h) % 16 - 8) / 4 for h in range(16)]
    sample = dict(layer=index, position=255, hidden=hidden, operator_weight=operator_weight,
                  normalized=normalized, logits=logits)
    if index in (2, 4):
        for role, salt in (("q", 3), ("k", 4)):
            raw, weight = signal(index, 128, salt), signal(index, 128, salt + 2)
            sample[role], sample[role + "_weight"] = raw, weight
            norm = sample[role + "_norm"] = rms(raw, weight)
            sample["rotated_" + role] = rotate(norm, sample["position"], kind)
        sample["v"] = signal(index, 128, 7)
        sample["appended_k"] = sample["rotated_k"].copy()
        sample["appended_v"] = sample["v"].copy()
        attended = [[(h + 1) / 8, -(h + 3) / 8] for h in range(16)]
        gated = [[f32(x / (1 + math.exp(-gate))) for x in pair] for gate, pair in zip(logits, attended)]
        projected, post_weight = signal(index, 2048, 8), signal(index, 2048, 9)
        post = rms(projected, post_weight)
        residual = [f32(a + b) for a, b in zip(hidden, post)]
        sample.update(attended=attended, gated=gated, projected=projected, post_weight=post_weight,
                      post=post, residual=residual, cpu_residual=residual.copy())
    return sample


def graph_run(variant, samples):
    group = CASES["executor"]
    local = variant == "local_hvx"
    number = int(local)
    ids = dict(session_id=11, epoch=7, plan_id=42 + number, sequence_id=51 + number,
               sequence_no=1, generation=8 + number, request_id=100 + number)
    registration = dict(epoch=7, host_plan_id=ids["plan_id"], dsp_plan_id=ids["plan_id"], host_rc=0, dsp_rc=0)
    request = dict(ids, start_position=0, valid_tokens=256, cancel_token=88 + number, deadline_ns=500000000)
    completion = dict(ids, status="ok", end_position=256, finite=1)
    layers = []
    for i, (index, kind) in enumerate(group["layers"]):
        sample = samples[index]
        digest = plane_hash([sample["normalized"]], 2048)
        ops = deepcopy(group["ops"])
        ops[0]["output_sha256"] = digest
        for op in ops:
            op.update(device="cdsp", status=0)
            if "m" not in op:
                continue
            gate = op["op"] == "attn_gate"
            hvx = gate and local
            output = op["op"] == "attn_output"
            op.update(k=2048, n=256, weight=f"blk.{index}.{op['op']}.weight", tag="HVX1" if hvx else "HMI1",
                      dispatch=10 * (i + 1) + (2 if output else int(hvx)))
            if not output:
                op["input_sha256"] = digest
            if gate:
                op["logits"] = sample["logits"].copy()
        start = 5000 * i
        layers.append(dict(deepcopy(group[kind]), index=index, kind=kind, ops=ops, ready_us=start,
                           fenced_us=start + (1800 if local else 2000) + 10 * i))
    return dict(variant=variant, clock="HAP_perf_get_time_us", input_ids=list(range(256)),
                registration=registration, request=request, completion=completion, layers=layers, data_submissions=1)


def spans(block, first, end):
    # The committed prefix and the staged append do not alias. Split a ring
    # transfer at wrap, and never charge padding to the odd final panel.
    ranges = []
    while first < end:
        if first < block["prefix"]:
            slot = first % block["capacity"]
            n = min(end, block["prefix"], first + block["capacity"] - slot) - first
            source = "ring"
        else:
            slot = first - block["prefix"]
            n, source = end - first, "stage"
        ranges.append(dict(source=source, offset=128 + slot * 2048, bytes=n * 2048))
        first += n
    return ranges


def diagnostic(spec, include_invisible=False):
    block = deepcopy(spec)
    start, n = block["prefix"], block["rows"]
    end = start + n
    tiles = block["tiles"] = []
    for first in range(block["first_key"], end, 32):
        limit = min(first + 32, end)
        masks = []
        for p, permitted in enumerate(block["allow"], start):
            masks.append(sum(1 << (key - first) for key in range(first, limit)
                             if key <= p and (block["layer"] == 2 or p - key < 256)
                             and (permitted is None or key in permitted)))
        if not any(masks) and not include_invisible:
            continue
        reads = sum(mask.bit_count() for mask in masks)
        groups = [dict(kv=g, heads=list(range(4 * g, 4 * g + 4)), key_reads=reads, value_reads=reads)
                  for g in range(4)]
        at = 10 * len(tiles)
        ranges = spans(block, first, limit)
        tiles.append(dict(first=first, masks=masks, k=ranges, v=deepcopy(ranges), groups=groups,
                          issued=at + 1, visible=at + 2, last_reads=[at + 4 + r if mask else None
                                                                    for r, mask in enumerate(masks)], retired=at + 8))
    for plane in ("k", "v"):
        block[plane + "_bytes"] = sum(span["bytes"] for tile in tiles for span in tile[plane])
        block[plane + "_fences"] = sum(len(tile[plane]) for tile in tiles)
    block["writes"] = [dict(position=p, slot=p % block["capacity"], at=100 + p - start) for p in range(start, end)]
    block["score_allocations"] = dict(panel=dict(domain="vtcm", shape=[n, 16, 32], bytes=n * 16 * 32 * 4))
    return block


@lru_cache(maxsize=1)
def executor_bytes():
    group = CASES["executor"]
    record = deepcopy(group["record"])
    pin = synthetic.BASELINE["settings"]
    record["model"].update(sha256=pin["model_sha256"], bytes=pin["model_bytes"])
    samples = {i: layer_sample(i, kind) for i, kind in group["layers"]}
    record["runs"] = [graph_run(variant, samples) for variant in ("joint", "local_hvx")]
    record["captures"] = [samples[2], samples[4]]
    record["blocks"] = [diagnostic(block) for block in group["blocks"]]
    return json.dumps(record, separators=(",", ":"), allow_nan=False).encode()


def executor_input(case):
    # Independent documents: no mutation aliases across variants, projections,
    # CPU references, readbacks or cases, including during RED preparation.
    record = json.loads(executor_bytes())
    if "swap_ops" in case:
        a, b = case["swap_ops"]
        ops = record["runs"][0]["layers"][0]["ops"]
        ops[a], ops[b] = ops[b], ops[a]
    if "cpu_scale" in case:
        sample = record["captures"][1]
        sample["cpu_residual"] = [f32(x * case["cpu_scale"]) for x in sample["residual"]]
    if "shift_rope" in case:
        sample = record["captures"][case["shift_rope"]]
        sample["rotated_q"] = rotate(sample["q_norm"], 0, "sliding")
    if case.get("ungate_last"):
        sample = record["captures"][0]
        sample["gated"][-1][-1] = sample["attended"][-1][-1]
    if case.get("invisible_dma"):
        record["blocks"][1] = diagnostic(CASES["executor"]["blocks"][1], include_invisible=True)
    return mutate(record, case), None


class H5AttentionTests(unittest.TestCase):
    def test_exact_self_inclusive_witnesses_and_absolute_endpoints(self):
        for name, expected in (("full", 128.0), ("sliding", 128.5)):
            record, oracle = case_input({"input": name})
            self.assertEqual(record["prefix"], 0)
            self.assertEqual(record["rows"][-1]["position"], 256)
            self.assertEqual(oracle[-1], [expected])
            self.assertAlmostEqual(record["cpu"]["output"][-1][0], expected, delta=2e-4)
        record, oracle = case_input({"input": "endpoints"})
        self.assertEqual(oracle, [[257.0], [513.0], [386.5]])
        record["rows"][0]["allow"] = [256, 513]
        with self.assertRaisesRegex(ValueError, "^EmptyMask$"):
            dense(record, record["rows"][0])

    def test_dense_rescale_and_empty_tile_controls(self):
        record, oracle = case_input({"input": "rise"})
        e = math.exp(-1)
        mass = 1 + 2 * e + 2 * e * e
        numerator = 9 + 10 * e + 4 * e * e
        self.assertAlmostEqual(oracle[0][0], numerator / mass, delta=2e-11)
        a, b, c = (tile["states"] for tile in record["tiles"])
        self.assertEqual(a[0], dict(maximum=-2.0, mass=2.0, numerator=4.0))
        self.assertEqual(a[1], dict(maximum=0.0, mass=0.0, numerator=0.0))
        self.assertEqual(b[2], a[2])
        self.assertEqual(c[0], dict(maximum=0.0, mass=f32(mass), numerator=f32(numerator)))
        self.assertEqual(c[1], b[1])
        record, _ = case_input({"input": "skip"})
        self.assertEqual([t["first"] for t in record["tiles"]], [0, 64])

    def test_gqa_and_chunk_invariance_including_cancelled_append(self):
        _, oracle = case_input({"input": "gqa"})
        self.assertEqual(oracle[0][::128], [11.0] * 4 + [-23.0] * 4 + [37.0] * 4 + [91.0] * 4)
        for a, b in (("small", "split"), ("continue", "cancel")):
            first, reference = case_input({"input": a})
            second, replay = case_input({"input": b})
            self.assertEqual(reference, replay)
            self.assertEqual(first["cpu"], second["cpu"])
            self.assertEqual(first["turns"][-1]["cache"], second["turns"][-1]["cache"])
        cancelled = second["turns"][0]
        self.assertEqual(cancelled["cache"], second["initial_cache"])
        self.assertEqual(cancelled["events"][2], dict(op="stage_k", position=511))
        self.assertEqual(cancelled["output"], [])

    def test_four_rows_need_259_keys_and_old_slots_until_last_read(self):
        record, _ = executor_input({})
        sliding, full = record["blocks"]
        first, last = sliding["tiles"][0], sliding["tiles"][-1]
        self.assertEqual(first["masks"], [0xfffffffe, 0xfffffffc, 0xfffffff8, 0xfffffff0])
        self.assertEqual(last["masks"], [1, 3, 7, 15])
        self.assertEqual([span["bytes"] for span in first["k"]], [4096, 61440])
        self.assertEqual(last["v"], [dict(source="stage", offset=128, bytes=8192)])
        visible = [{t["first"] + bit for t in sliding["tiles"] for bit in range(32) if t["masks"][r] & (1 << bit)}
                   for r in range(4)]
        self.assertEqual([len(keys) for keys in visible], [256] * 4)
        self.assertEqual(set.union(*visible), set(range(255, 514)))
        for r, write in enumerate(sliding["writes"][1:]):
            evicted = write["position"] - 256
            self.assertIn(evicted, visible[r])
            self.assertNotIn(evicted, visible[r + 1])
            self.assertGreater(write["at"], first["last_reads"][r])
        self.assertEqual([t["first"] for t in full["tiles"]], [0, 64])
        self.assertEqual(full["k_bytes"], 35 * 2048)

    def check_cases(self, name, api, prepare):
        group = CASES[name]
        validate = None
        if (HERE / "h5_attention.py").is_file():
            if __package__:
                from . import h5_attention
            else:
                import h5_attention
            validate = getattr(h5_attention, api)
        for case in group["valid"] + group["invalid"]:
            with self.subTest(case=case["case"]):
                record, oracle = prepare(case)
                if oracle is not None and "expect" in case:
                    self.assertEqual(record["cpu"]["cache"], record["turns"][-1]["cache"])
                    for row, cpu in zip(oracle, record["cpu"]["output"], strict=True):
                        for ref, observed in zip(row, cpu, strict=True):
                            self.assertAlmostEqual(ref, observed, delta=1e-5 + 1e-4 * abs(ref))
                if validate is None:
                    continue  # Exercise every mutation path before reporting RED.
                if "error" in case:
                    with self.assertRaises(ValueError) as result:
                        validate(record)
                    self.assertEqual(str(result.exception), case["error"])
                    continue
                report = validate(record)
                for key, expected in case["expect"].items():
                    self.assertEqual(json.dumps(report[key], sort_keys=True, allow_nan=False),
                                     json.dumps(expected, sort_keys=True, allow_nan=False), key)
                if oracle is not None:
                    for row, actual in zip(oracle, report["dense"], strict=True):
                        for ref, observed in zip(row, actual, strict=True):
                            self.assertAlmostEqual(ref, observed, delta=2e-11)
        if validate is None:
            self.fail(MISSING)

    def test_case_outputs_cache_and_transactional_append(self):
        self.check_cases("case", "validate_case", case_input)

    def test_plan_captures_synchronous_gate_comparison_and_kv_traffic(self):
        self.check_cases("executor", "validate_executor_evidence", executor_input)


if __name__ == "__main__":
    unittest.main()

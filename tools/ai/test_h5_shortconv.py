#!/usr/bin/env python3
"""H5.2H.RED: python3 -B tools/ai/test_h5_shortconv.py -v

Offline only. validate_case(record) replays the full FP32 operator and each
sequence's history from the inputs, not from the diagnostic taps. Compare
binary32 words (including signed zero) and corrected integer dots exactly.
validate_executor_evidence(record) reconciles the GGUF/config/shape inventory,
shared boundaries and matched per-layer observations. Both return the tested
report fields or raise ValueError with the exact reason.

The metadata and arithmetic contracts are pinned; all payloads, dispatches
and windows are synthetic. Neither a real GGUF inventory, CPU capture, DSP
execution, approved shared primitive nor a performance result is implied.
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
CASES = synthetic.fixture("shortconv_cases.json")
MISSING = "unsupported: tools/ai/h5_shortconv.py missing"
WIDTH, TAPS, HISTORY = 2048, 7, 6
ZERO = "00000000" * WIDTH
GUARD = "a55aa55a" * WIDTH
EMPTY = (None,) * HISTORY
FLOAT = struct.Struct("<f")


def f32(x):
    return FLOAT.unpack(FLOAT.pack(x))[0]


def encode(row):
    return struct.pack(f"<{len(row)}f", *row).hex()


def lane(row, channel):
    return FLOAT.unpack(bytes.fromhex(row[8 * channel:8 * (channel + 1)]))[0]


def digest(rows):
    h = hashlib.sha256()
    for row in rows:
        h.update(bytes.fromhex(row))
    return h.hexdigest()


def expand(spec):
    default, changes = spec
    row = [f32(default)] * WIDTH
    for channel, value in changes:
        row[channel] = f32(value)
    return row


@lru_cache(maxsize=None)
def parameters(layer):
    src = deepcopy(CASES["parameters"])
    for tensor in src.values():
        tensor["name"] = f"blk.{layer}.{tensor['name']}"
    # Distinct signed W8 rows, not a single set of results renamed 13 times.
    for m, _, codes in src["in_proj"]["rows"]:
        if m == WIDTH - 1:
            codes[0][1] += layer
    return src


def rms(values, norm):
    # ops.zig: serial rounded sum, binary32 sqrt and reciprocal, then two
    # multiplies in this order. Never center or reduce each slab separately.
    squares = 0.0
    for x in values:
        squares = f32(squares + f32(x * x))
    denom = f32(f32(squares / WIDTH) + f32(norm["epsilon"]))
    scale = f32(1 / f32(math.sqrt(denom)))
    return [f32(f32(x * scale) * gamma) for x, gamma in zip(values, expand(norm["weight"]))]


def project(values, matrix):
    # One complete K2048 group. Decode signed activations directly rather
    # than duplicating the biased HMI1 dot and its 128 * sum_w correction.
    dx = f32(max(map(abs, values)) / 127)
    inv = f32(1 / dx) if dx else 0.0
    output = [0.0] * matrix["shape"][0]
    dots = []
    for m, dw, codes in matrix["rows"]:
        dot = sum(round(f32(values[k] * inv)) * w for k, w in codes)
        dots.append(dot)
        output[m] = f32(0.0 + f32(f32(dot) * f32(dx * f32(dw))))
    return output, tuple(dots)


def add(left, right):
    return [f32(x + y) for x, y in zip(left, right)]


@lru_cache(maxsize=32)
def inputs(layer, sample, pre_fault):
    p = parameters(layer)
    hidden = expand(CASES["samples"][sample])
    u = rms(hidden, p["operator_rms"])
    if pre_fault == "double_pre":
        u = rms(u, p["operator_rms"])
    bcx, dots = project(u, p["in_proj"])
    b, c = bcx[:WIDTH], bcx[WIDTH:2 * WIDTH]
    if pre_fault == "cross":
        b, c = c, b
    bx = [f32(g * x) for g, x in zip(b, bcx[2 * WIDTH:])]
    return hidden, u, bcx, dots, bx, c


@lru_cache(maxsize=32)
def frame(layer, window, fault=None):
    # Absolute chronological window, independent of how the requests split.
    # Keep the projection bytes intact when crossing the two consumers.
    pre = fault if fault in ("cross", "double_pre") else None
    p = parameters(layer)
    hidden, u, bcx, first, bx, c = inputs(layer, window[-1], pre)
    past = [inputs(layer, name, pre)[4] if name is not None else None for name in window]
    convolution = [0.0] * WIDTH
    for channel, taps in p["filter"]["rows"]:
        weights = reversed(taps) if fault == "reverse" else taps
        acc = 0.0
        for row, w in zip(past, weights):
            value = 0.0 if row is None else row[channel]
            term = f32(value * f32(w))
            acc = acc + term if fault == "wide_sum" else f32(acc + term)
        convolution[channel] = f32(acc)
    gated = [f32(x * g) for x, g in zip(convolution, c)]
    projected, second = project(gated, p["out_proj"])
    post = rms(projected, p["post_rms"])
    if fault == "omit_post":
        post = projected
    elif fault == "double_post":
        post = rms(post, p["post_rms"])
    elif fault == "early_add":
        post = rms(add(hidden, projected), p["post_rms"])
    out = post if fault == "early_add" else add(u if fault == "wrong_skip" else hidden, post)
    if fault == "double_add":
        out = add(out, post)
    return dict(hidden=encode(hidden), normalized=encode(u), bcx=encode(bcx), in_dots=first,
                bx=encode(bx), convolution=encode(convolution), gated=encode(gated),
                projected=encode(projected), out_dots=second, post=encode(post), output=encode(out))


def windows(stream, start, count):
    padded = EMPTY + tuple(stream)
    for t in range(start, start + count):
        yield padded[t:t + TAPS]


def reference(layer, rows, op, x, y):
    matrix = parameters(layer)[op]
    m, k = matrix["shape"]
    return dict(synthetic.BASELINE["routes"]["m6"]["body"], tensor=matrix["name"], m=m, k=k,
                n=len(rows), checked=m * len(rows), input_sha256=digest(r[x] for r in rows),
                output_sha256=digest(r[y] for r in rows))


def make_turn(layer, index, spec, state, fault):
    seq = spec["seq"]
    pos, generation, history = state.get(seq, (0, 1, [ZERO] * HISTORY))
    op = spec.get("op", "run")
    n, pad = spec.get("n", 0), spec.get("pad", 0)
    done = spec.get("interrupt_after", n)
    stream = CASES["streams"][seq]
    request = dict(op=op, epoch=11, seq=seq, generation=generation, id=index + 1, start=pos,
                   valid=n, mask=[True] * n + [False] * pad, interrupt_after=spec.get("interrupt_after"))
    rows = [frame(layer, w, fault) for w in windows(stream, pos, done)]
    hidden = [encode(expand(CASES["samples"][s])) for s in stream[pos:pos + n]]
    hidden.extend([encode(expand(CASES["samples"]["poison"]))] * pad)
    staged = (history + [row["bx"] for row in rows])[-HISTORY:]
    if op == "run":
        end, after = pos + n, staged
    elif op == "cancel":
        end, after = pos, history
    else:  # explicit reset, or CPU Session.abortPrefill after execution began
        end, after = 0, [ZERO] * HISTORY
    next_generation = generation + int(op != "run")
    state[seq] = (end, next_generation, after)
    output = [r["output"] for r in rows] if op == "run" else [GUARD] * n
    output.extend([GUARD] * pad)
    status = "cancelled" if op in ("cancel", "abort") else "ok"
    completion = dict(epoch=11, seq=seq, generation=generation, id=index + 1, status=status,
                      next_generation=next_generation, end=end, finite=True, fenced=True,
                      published_bytes=4 * WIDTH * n if op == "run" else 0)
    turn = dict(request=request, completion=completion, steps=list(CASES["steps"][op]),
                hidden=hidden, hidden_after=hidden.copy(), read_rows=list(range(done)),
                before=history.copy(), staged=staged.copy(), after=after.copy(), output=output,
                repeat_output_sha256=digest(output), repeat_history_sha256=digest(after))
    if rows:
        original = [frame(layer, w) for w in windows(stream, pos, done)] if fault else rows
        turn["method6"] = dict(in_proj=reference(layer, original, "in_proj", "normalized", "bcx"),
                               out_proj=reference(layer, original, "out_proj", "gated", "projected"))
        for name in ("normalized", "bcx", "bx", "convolution", "gated", "projected", "post"):
            turn[name] = [row[name] for row in rows]
        for name in ("in_dots", "out_dots"):
            turn[name] = [list(row[name]) for row in rows]
    return turn


def case_input(case):
    group = CASES["boundary"]
    layer = case.get("layer", 0)
    schedule = group["schedules"][case.get("input", "impulse")]
    if "split" in case:
        cut = case["split"]
        schedule = [{"seq": "A", "n": cut}, {"seq": "A", "n": len(CASES["streams"]["A"]) - cut}]
    state = {}
    turns = [make_turn(layer, i, spec, state, case.get("fault")) for i, spec in enumerate(schedule)]
    record = dict(deepcopy(group["record"]), layer=layer, parameters=deepcopy(parameters(layer)), turns=turns)
    for i, tensor, t, channel, bits in case.get("poke", []):
        # Mutate one exact binary32 word; never append to a truncated row.
        rows = turns[i][tensor]
        lo = 8 * channel
        old = rows[t][lo:lo + 8]
        new = bytes.fromhex(bits)[::-1].hex()
        if len(old) != 8 or len(new) != 8 or new == old:
            raise ValueError(f"ineffective word mutation: {case['case']}")
        rows[t] = rows[t][:lo] + new + rows[t][lo + 8:]
    expected = {}
    if "expect" in case:
        expected["history_sha256"] = {key: digest(value[2]) for key, value in state.items()}
        expected["output_sha256"] = digest(row for t in turns if t["request"]["op"] == "run"
                                           for row in t["output"][:t["request"]["valid"]])
    return synthetic.apply_case(record, case), expected


def inventory():
    group = CASES["inventory"]
    result = deepcopy(group["record"])
    # Keep the three sources independent. Schema 1 has shapes, not layer IDs
    # or full/sliding labels. A five-projection block and an eight-projection
    # block have different signatures; both end with up, gate and down.
    events = []
    for size in group["trace_blocks"]:
        for j in group["trace_shapes"][str(size)]:
            shape = synthetic.BASELINE["inventory"][j]
            events.append(dict(seq=len(events), m=shape["m"], k=shape["k"], n=256, path="hmx", dtype="Q8_0"))
    events.append(dict(seq=len(events), m=128000, k=2048, n=1, path="cpu", dtype="Q8_0"))
    result["trace"] = dict(schema=1, source="synthetic_shape_replay", events=events)
    gguf = result["gguf"]
    gguf["sha256"] = synthetic.BASELINE["settings"]["model_sha256"]
    gguf["blocks"] = []
    for i, kv in enumerate(gguf["lfm3"]["attention"]["head_count_kv"]):
        names = group["attention_tensors" if kv else "conv_tensors"]
        block = [dict(name=f"blk.{i}.{name}.weight", dims=list(dims), dtype=dtype) for name, dims, dtype in names]
        gguf["blocks"].append(block)
    return result


def trial(layer, i, route, binding):
    control = route == "method6"
    start = (i + 1) * 100_000_000 + (0 if control else 30_000_000)
    elapsed = 10_000_000 + (i if control else 12 - i) * 100_000
    ops = deepcopy(CASES["boundary"]["record"]["ops"])
    for op in ops:
        projection = op["op"] in ("in_proj", "out_proj")
        op["device"] = "cpu" if control and not projection else "cdsp"
        if projection:
            op["tensor"] = parameters(layer)[op["op"]]["name"]
            op["kernel"] = "HMI1"
            if control:
                op["method"] = "0x06030200"
    return dict(requested=route, selected=route, reported=route, fallback=None,
                settings=deepcopy(CASES["evidence"]["settings"]), binding=binding.copy(), ops=ops,
                window_ns=[start, start + elapsed], fenced=True, status=0, finite=True,
                history=deepcopy(CASES["boundary"]["record"]["history"]), checked_words=256 * WIDTH)


@lru_cache(maxsize=1)
def executor():
    record = deepcopy(CASES["evidence"]["record"])
    record["inventory"] = inventory()
    record["layers"] = []
    # The independent paired runs start with a clean history. Cycle only the
    # input, NOT the output: six chronological bx rows survive each wrap.
    stream = (CASES["streams"]["A"] * 29)[:256]
    for i, layer in enumerate(CASES["evidence"]["layers"]):
        rows = [frame(layer, w) for w in windows(stream, 0, len(stream))]
        binding = dict(layer=layer, tokens=len(rows), input_sha256=digest(r["hidden"] for r in rows),
                       before_sha256=digest([ZERO] * HISTORY), output_sha256=digest(r["output"] for r in rows),
                       history_sha256=digest(r["bx"] for r in rows[-HISTORY:]))
        record["layers"].append(dict(layer=layer, reference=binding,
                                     control=trial(layer, i, "method6", binding),
                                     candidate=trial(layer, i, "shortconv-sync-fp32", binding)))
    return record


def evidence_input(case):
    return synthetic.apply_case(deepcopy(executor()), case), {}


class H5ShortConvTests(unittest.TestCase):
    def test_exact_impulse_with_distinct_consumers_and_closed_gate(self):
        # +/-32 everywhere makes epsilon round away; gamma[0]=127 gives
        # dx=1. B=2, x=1, C=3 on row 0. Later B=-2, but C remains 3.
        def trace(**case):
            return case_input(case)[0]["turns"][0]

        good = trace()
        self.assertEqual([lane(good["bcx"][0], c) for c in (0, WIDTH, 2 * WIDTH)], [2, 3, 1])
        self.assertEqual([lane(r, 0) for r in good["gated"]], [42, -36, 30, -24, 18, -12, 6, 0, 0])
        self.assertEqual(good["before"], [ZERO] * HISTORY)
        reverse, cross = trace(fault="reverse"), trace(fault="cross")
        self.assertEqual(lane(reverse["gated"][0], 0), 6)
        self.assertEqual([lane(r, 0) for r in cross["gated"][:2]], [42, 36])
        self.assertNotEqual(cross["output"][1], good["output"][1])
        closed = trace(input="closed")
        self.assertEqual([lane(r, 0) for r in closed["gated"]], [0, -36])
        self.assertEqual([lane(r, 0) for r in closed["after"]], [0, 0, 0, 0, 2, 0])

    def test_chunking_and_interleaving_match_isolated_complete_streams(self):
        for seq in ("A", "B"):
            whole = case_input({"input": seq})[0]["turns"][0]
            for case in CASES["boundary"]["valid"]:
                if "split" not in case and case.get("input") not in ("interleaved", "cancel", "padded", "steps"):
                    continue
                if seq == "B" and case.get("input") != "interleaved":
                    continue
                with self.subTest(seq=seq, case=case["case"]):
                    turns = [t for t in case_input(case)[0]["turns"] if t["request"]["seq"] == seq]
                    output = [r for t in turns if t["request"]["op"] == "run"
                              for r in t["output"][:t["request"]["valid"]]]
                    self.assertEqual(output, whole["output"])
                    self.assertEqual(turns[-1]["after"], whole["after"])

    def test_oldest_first_binary32_rounding(self):
        good = case_input({"input": "rounding"})[0]["turns"][0]
        wide = case_input({"input": "rounding", "fault": "wide_sum"})[0]["turns"][0]
        self.assertEqual(good["convolution"][:6], wide["convolution"][:6])
        self.assertEqual(lane(good["convolution"][6], 31), 2 ** -24)
        self.assertEqual(lane(wide["convolution"][6], 31), 2 ** -23)

    def check_cases(self, api, prepare, group):
        validate = None
        if (HERE / "h5_shortconv.py").is_file():
            if __package__:
                from . import h5_shortconv
            else:
                import h5_shortconv
            validate = getattr(h5_shortconv, api)
        for case in group["valid"] + group["invalid"]:
            with self.subTest(case=case["case"]):
                record, derived = prepare(case)
                if validate is None:
                    continue  # Exercise every mutation path even on RED.
                if "error" in case:
                    with self.assertRaises(ValueError) as result:
                        validate(record)
                    self.assertEqual(str(result.exception), case["error"])
                else:
                    report = validate(record)
                    for key, expected in {**case["expect"], **derived}.items():
                        self.assertEqual(json.dumps(report[key], sort_keys=True, allow_nan=False),
                                         json.dumps(expected, sort_keys=True, allow_nan=False), key)
        if validate is None:
            self.fail(MISSING)

    def test_ordered_metadata_branch_and_shape_inventory(self):
        self.check_cases("validate_executor_evidence", evidence_input, CASES["inventory"])

    def test_shortconv_residual_and_state(self):
        self.check_cases("validate_case", case_input, CASES["boundary"])

    def test_shared_primitives_and_matched_layer_controls(self):
        self.check_cases("validate_executor_evidence", evidence_input, CASES["evidence"])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""H5.2F.RED: python3 -B tools/ai/test_h5_ffn.py -v

Offline contract for h5_ffn.py, synchronous method-6-compatible FP32 only.
validate_case(record) replays the source, not a supplied reference checksum.
Check every live word, including signed zeros, and name the first mismatching
zero-based token/channel in token-major order. Diagnostic taps are not RPC
reply extensions. validate_executor_evidence(record) reconciles separate
untimed captures and fenced controls, never inferring a board result from them.
Both return the tested report fields or raise ValueError with the exact reason.

These are synthetic inputs at the pinned widths, NOT a GGUF or device capture.
No accelerator, model, clock, SDK, transport, timing or promotion proof here.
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
    from .test_h5_epilogue import f32, number, word
else:
    import test_h5_mapping as synthetic
    from test_h5_epilogue import f32, number, word


HERE = Path(__file__).resolve().parent
CASES = synthetic.fixture("ffn_cases.json")
MISSING = "unsupported: tools/ai/h5_ffn.py missing"
WIDTH, HIDDEN, GROUP = 2048, 7680, 2048
PROJECTIONS = {"W1": ("u", "g"), "W3": ("u", "v"), "W2": ("z", "d")}


def expand(spec):
    default, changes = spec
    row = [word(default)] * WIDTH
    for channel, value in changes:
        row[channel] = word(value)
    return row


def weights(layer):
    result = {}
    for op, matrix in CASES["source"]["weights"].items():
        entry = synthetic.BASELINE["inventory"][int(op == "W2")]
        slab, offset = synthetic.CASES["mapping"]["layout"][str(entry["k"])]
        rows = []
        for channel, group, dw, codes in matrix["rows"]:
            # Three distinct matrices per layer, not a single payload relabelled
            # 24 times. Layer 8 is the literal pilot in the JSON file.
            if channel == 31 and op == "W1":
                codes = [[1, -17 - layer]]
            elif channel == 31 and op == "W3":
                codes = [[1, 1 + layer]]
            elif channel == 2047 and op == "W2":
                codes = [[1535, 1 + (layer - 8) % 24]]
            rows.append(dict(channel=channel, group=group, dw=word(dw), codes=codes,
                             sum_w=sum(q for _, q in codes)))
        result[op] = dict(tensor=f"blk.{layer}.{matrix['name']}", shape=[entry["m"], entry["k"]],
                          strides=[slab, 1024], extent=entry["ranges"][0], scale_group=GROUP,
                          scale_offset=offset, rows=rows)
    return result


def source(layer, zero=False):
    spec = CASES["source"]
    tokens = spec["tokens"][-1:] if zero else spec["tokens"]
    x = [expand(t["layer_input"]) for t in tokens]
    update = [expand(t["operator_update"]) for t in tokens]
    # The preceding attention/ShortConv branch ends at this already-normalized
    # update. F consumes the sum, NOT x, and never replays that branch.
    residual = [[word(number(a) + number(b)) for a, b in zip(row, delta)] for row, delta in zip(x, update)]
    norms = {key: dict(tensor=f"blk.{layer}.{value['name']}", epsilon=word(1e-5), stride=4,
                       weight=expand(value["weight"])) for key, value in spec["norms"].items()}
    return dict(layer_input=x, operator_update=update, residual=residual, norms=norms, weights=weights(layer))


def normalize(values, norm, width=WIDTH):
    # ops.zig: serial binary32 sum of rounded squares, then rsqrt, then
    # two rounded multiplies. No centering and no fused multiply-add.
    gamma = list(map(number, norm["weight"]))
    rows = []
    for row in values:
        out = []
        for start in range(0, WIDTH, width):
            squares = 0.0
            for i in range(start, start + width):
                squares = f32(squares + f32(row[i] * row[i]))
            denominator = f32(f32(squares / width) + number(norm["epsilon"]))
            inv = f32(1 / f32(math.sqrt(denominator)))
            out.extend(f32(f32(row[i] * inv) * gamma[i]) for i in range(start, start + width))
        rows.append(out)
    return rows


@lru_cache(maxsize=256)
def silu(g):
    # Independent scalar evaluation of the strict expNeg4 range reduction in
    # ops.zig. Compare separately with libm FP64; expf isn't a bitwise oracle.
    a = min(abs(g), 104.0)
    if a > f32(1.5 * math.log(2)):
        k = int(f32(f32(a * f32(math.log2(math.e))) + 0.5))
    else:
        k = int(a > f32(0.5 * math.log(2)))
    hi = f32(a - f32(k * f32(6.9314575195e-1)))
    lo = f32(k * f32(1.4286067653e-6))
    r = f32(hi - lo)
    square = f32(r * r)
    polynomial = f32(f32(1.6666625440e-1) - f32(square * f32(2.7667332906e-3)))
    c = f32(r + f32(square * polynomial))
    correction = f32(f32(f32(f32(r * c) / f32(2 + c)) + lo) - hi)
    tail = f32(math.ldexp(f32(1 + (correction if a > 2 ** -13 else -a)), -k))
    return f32(g * f32((tail if g < 0 else 1.0) / f32(1 + tail)))


def pack(values, divisor=127, slab_group=None):
    packed = []
    for row in values:
        groups = []
        for start in range(0, len(row), GROUP):
            live = row[start:start + GROUP]
            dx = f32(max(map(abs, live)) / divisor)
            # The faulty schedule commits M32 codes before the reduction is
            # complete. It still reports the correct final group dx.
            step = 32 if start // GROUP == slab_group else GROUP
            codes = []
            for i in range(0, len(live), step):
                slab = live[i:i + step] if step == 32 else live
                scale = f32(max(map(abs, slab)) / divisor) if step == 32 else dx
                inv = f32(1 / scale) if scale else 0.0
                codes.extend(128 + round(f32(x * inv)) for x in slab)
            groups.append(dict(k0=start, width=len(live), dx=word(dx), codes=codes))
        packed.append(groups)
    return packed


def project(packed, matrix):
    values, partials = [], []
    for groups in packed:
        acc = [0.0] * matrix["shape"][0]
        taps = []
        for row in matrix["rows"]:
            channel, group = row["channel"], groups[row["group"]]
            raw = sum(group["codes"][k] * w for k, w in row["codes"])
            dot = raw - 128 * row["sum_w"]
            scale = f32(number(group["dx"]) * number(row["dw"]))
            term = f32(f32(dot) * scale)
            acc[channel] = f32(acc[channel] + term)
            taps.append(dict(raw=raw, corrected=dot, scale=word(scale), term=word(term), acc=word(acc[channel])))
        partials.append(taps)
        values.append(acc)
    return values, partials


def add(left, right):
    return [[f32(a + b) for a, b in zip(x, y)] for x, y in zip(left, right)]


def forward(src, fault=None):
    # Generate actual counterfactual downstream data, not a fault flag that
    # might tell a validator the answer. Never alter the method-6 controls.
    r = [list(map(number, row)) for row in src["residual"]]
    pre, post = src["norms"]["ffn_norm"], src["norms"]["post_ffn_norm"]
    u = normalize(r, pre)
    if fault == "double_norm":
        u = normalize(u, pre)
    packs = {"shared": pack(u)}
    if fault == "requantize_up":
        packs["up"] = pack(u, divisor=63)
    w = src["weights"]
    g, p1 = project(packs["shared"], w["W1"])
    v, p3 = project(packs.get("up", packs["shared"]), w["W3"])
    if fault == "swap":
        g, v = v, g
    z = [[f32(silu(gate) * up) for gate, up in zip(x, y)] for x, y in zip(g, v)]
    if fault == "half_z":
        z = [[struct.unpack("<e", struct.pack("<e", x))[0] for x in row] for row in z]
    packs["down"] = pack(z, slab_group={"slab_first": 0, "slab_tail": 3}.get(fault))
    d, p2 = project(packs["down"], w["W2"])
    if fault == "omit_post":
        branch = d
    elif fault == "add_before_post":
        branch = normalize(add(r, d), post)
    else:
        branch = normalize(d, post, 32 if fault == "local_post" else WIDTH)
    out = branch if fault == "add_before_post" else add(u if fault == "lost_residual" else r, branch)
    return dict(u=u, g=g, v=v, z=z, d=d, post=branch, out=out), packs, dict(W1=p1, W3=p3, W2=p2)


def fp64(src, packs):
    # Same quantized representation; independently decode the signed bytes,
    # sum in binary64, and use libm instead of the binary32 SIMD polynomial.
    def rms(row, key):
        norm = src["norms"][key]
        denominator = math.sqrt(math.fsum(x * x for x in row) / WIDTH + number(norm["epsilon"]))
        return [x * number(gamma) / denominator for x, gamma in zip(row, norm["weight"])]

    def dot(op, groups):
        matrix = src["weights"][op]
        terms = {}
        for row in matrix["rows"]:
            group = groups[row["group"]]
            signed = sum((group["codes"][k] - 128) * q for k, q in row["codes"])
            terms.setdefault(row["channel"], []).append(signed * number(row["dw"]) * number(group["dx"]))
        result = [0.0] * matrix["shape"][0]
        for c, parts in terms.items():
            result[c] = math.fsum(parts)
        return result

    for t, residual in enumerate(src["residual"]):
        r = list(map(number, residual))
        g, v = (dot(op, packs["shared"][t]) for op in ("W1", "W3"))
        z = [a * b / (1 + math.exp(-a)) for a, b in zip(g, v)]
        d = dot("W2", packs["down"][t])
        post = rms(d, "post_ffn_norm")
        yield dict(u=rms(r, "ffn_norm"), g=g, v=v, z=z, d=d, post=post, out=[a + b for a, b in zip(r, post)])


def digest(rows, tokens):
    # Full dense, live, token-major, little-endian binary32 words. The 256-row
    # accounting controls cycle the three synthetic tokens, not sampled lanes.
    payload = [struct.pack(f"<{len(row)}f", *row) for row in rows]
    h = hashlib.sha256()
    for t in range(tokens):
        h.update(payload[t % len(payload)])
    return h.hexdigest()


def words(rows):
    return [list(map(word, row)) for row in rows]


def candidate(src, products, fault=None):
    values, packs, partials = products
    n = len(src["residual"])
    result = deepcopy(CASES["boundary"]["candidate"])
    result.update(packs=packs, projections={}, residual_after=src["residual"], output=words(values["out"]),
                  checked=n * WIDTH, published_bytes=4 * n * WIDTH)
    result["tap"].update({name: words(rows) for name, rows in values.items() if name != "out"})
    for op, (x, y) in PROJECTIONS.items():
        slot = "down" if op == "W2" else "shared"
        contract = dict(CASES["boundary"]["contract"], input=x)
        if fault == "requantize_up" and op == "W3":
            slot, contract["scaling"] = "up", "absmax/63"
        result["projections"][op] = dict(tensor=src["weights"][op]["tensor"], pack=slot, contract=contract,
                                         checked=n * len(values[y][0]), partials=partials[op])
    return result


@lru_cache(maxsize=None)
def template(layer, zero):
    src = source(layer, zero)
    products = forward(src)
    values = products[0]
    n = len(src["residual"])
    record = dict(CASES["boundary"]["record"], layer=layer, tokens=n, source=src, method6={}, views={},
                  candidate=candidate(src, products))
    for key in ("layer_input", "operator_update", "residual", *values):
        width = HIDDEN if key in ("g", "v", "z") else WIDTH
        record["views"][key] = dict(shape=[n, width], strides=[4 * width, 4], extent=4 * n * width, dtype="fp32")
    for op, (x, y) in PROJECTIONS.items():
        w = src["weights"][op]
        m, k = w["shape"]
        record["method6"][op] = dict(synthetic.BASELINE["routes"]["m6"]["body"], tensor=w["tensor"],
                                     m=m, k=k, n=n, input_sha256=digest(values[x], n),
                                     checked=m * n, output=words(values[y]))
    # Decode a fresh, unaliased observation per mutation (including residual
    # before/after, the independent references and the candidate debug taps).
    return json.dumps(record, separators=(",", ":")).encode(), digest(values["out"], n)


def case_input(case):
    encoded, expected = template(case.get("layer", 8), case.get("zero", False))
    record = json.loads(encoded)
    if "fault" in case:
        src = record["source"]
        record["candidate"] = candidate(src, forward(src, case["fault"]), case["fault"])
        record["candidate"]["residual_after"] = deepcopy(src["residual"])
    return synthetic.apply_case(record, case), expected


def trial(name, start, reference):
    spec = CASES["evidence"]["controls"][name]
    dispatches = spec["dispatches"]
    calls = []
    for kind, ops in [("setup", [])] + [("data", ops) for ops in dispatches] + [("ack", [])]:
        calls.append(dict(id=len(calls), kind=kind, ops=ops, packed_w_copy_bytes=0, tensor_arg_bytes=0, rc=0))
    operations = []
    for op in CASES["boundary"]["candidate"]["order"]:
        dispatch = next((c["id"] for c in calls if op in c["ops"]), None)
        operations.append(dict(op=op, dispatch=dispatch, device="cdsp" if dispatch else "cpu",
                               tensor=reference["tensors"].get(op)))
    transfers = []
    for direction, tensor in spec["transfers"]:
        width = HIDDEN if tensor in ("g", "v", "z") else WIDTH
        transfers.append(dict(direction=direction, tensor=tensor, bytes=4 * width * 256))
    return dict(requested=name, selected=name, reported=name, fallback=None, timed=True, debug_taps=False,
                window_ns=[start, start + 45_000_000], fenced=True, calls=calls, operations=operations,
                transfers=transfers, host_views=spec["host_views"], binding=reference["binding"],
                matched_slabs=[[m, m, m] for m in range(0, HIDDEN, 32)] if name == "fused" else [],
                status=0, finite=True, checked=256 * WIDTH, residual_after=reference["binding"]["input_sha256"],
                output_sha256=reference["output_sha256"])


@lru_cache(maxsize=1)
def evidence_bytes():
    record = dict(CASES["evidence"]["record"], model_sha256=synthetic.BASELINE["settings"]["model_sha256"])
    references = []
    for layer in range(24):
        src = source(layer)
        values = forward(src)[0]
        parameters = dict(weights=src["weights"], norms=src["norms"])
        payload = json.dumps(parameters, sort_keys=True, separators=(",", ":")).encode()
        binding = dict(layer=layer, tokens=256, parameters_sha256=hashlib.sha256(payload).hexdigest(),
                       input_sha256=digest([list(map(number, row)) for row in src["residual"]], 256))
        tensors = {op: w["tensor"] for bank in parameters.values() for op, w in bank.items()}
        hashes = {key: digest(rows, 256) for key, rows in values.items()}
        references.append(dict(binding=binding, tensors=tensors, output_sha256=hashes.pop("out"), taps=hashes))
    # Distinct diagnostic pass and three non-overlapping synthetic host
    # windows per weight set. Durations are deliberately identical.
    def stage(index, layer):
        ref = references[layer]
        base = 1_000_000_000 + 200_000_000 * index
        debug = dict(timed=False, window_ns=[base, base + 45_000_000], binding=ref["binding"], taps=ref["taps"])
        runs = {name: trial(name, base + 50_000_000 * i, ref)
                for i, name in enumerate(("per_projection", "batched", "fused"), 1)}
        return dict(layer=layer, reference=ref, debug=debug, runs=runs)

    record.update(captured=stage(0, 8), sweep=[stage(i + 1, i) for i in range(24)])
    return json.dumps(record, separators=(",", ":")).encode()


def evidence_input(case):
    return synthetic.apply_case(json.loads(evidence_bytes()), case), None


class H5FFNTests(unittest.TestCase):
    def test_strict_cpu_against_signed_fp64(self):
        src = source(8)
        values, packs, _ = forward(src)
        for t, expected in enumerate(fp64(src, packs)):
            for name, ref in expected.items():
                with self.subTest(token=t, tensor=name):
                    actual = values[name][t]
                    self.assertEqual(len(actual), len(ref))
                    errors = [abs(x - y) for x, y in zip(actual, ref)]
                    self.assertTrue(all(e <= 1e-5 + 1e-4 * abs(y) for e, y in zip(errors, ref)))
                    norm = math.hypot(*ref)
                    if norm <= 1e-5:
                        self.assertLessEqual(max(errors), 1e-5)
                    else:
                        self.assertLessEqual(math.hypot(*errors) / norm, 0.02)
                        cosine = math.fsum(x * y for x, y in zip(actual, ref)) / (math.hypot(*actual) * norm)
                        self.assertGreaterEqual(cosine, 0.999)

    def test_exact_packed_witnesses_and_late_outlier(self):
        # r[0] = +/-32 throughout: adding epsilon to 1024 rounds back
        # to 1024. Thus u[0] is signed gamma and dx=1 exactly.
        good = case_input({})[0]["candidate"]
        q = good["packs"]["shared"][0][0]
        self.assertEqual(q["dx"], "3f800000")
        self.assertEqual(q["codes"][:7], [255, 127, 128, 130, 130, 128, 126])
        self.assertEqual(good["projections"]["W1"]["partials"][0][0],
                         dict(raw=-127, corrected=1, scale="3f800000", term="3f800000", acc="3f800000"))
        # Last W2 group starts with SiLU(1)*1. Its *last* lane has g=32,
        # v=-8, z=-256, so the first code is 128 rather than 255.
        tail = good["packs"]["down"][0][3]
        self.assertEqual((tail["width"], tail["dx"], tail["codes"][0], tail["codes"][-1]),
                         (1536, "40010204", 128, 1))
        self.assertEqual(good["projections"]["W2"]["partials"][0][-1],
                         dict(raw=1, corrected=-127, scale="3f810204", term="c3000000", acc="c3000000"))
        bad = case_input({"fault": "slab_tail"})[0]["candidate"]
        self.assertEqual(bad["packs"]["down"][0][3]["dx"], tail["dx"])
        self.assertEqual(bad["packs"]["down"][0][3]["codes"][0], 255)
        self.assertEqual((good["tap"]["d"][0][1], bad["tap"]["d"][0][1]), ("00000000", "43800000"))
        self.assertNotEqual(good["output"][0][1], bad["output"][0][1])

    def check_cases(self, api, prepare, group):
        validate = None
        if (HERE / "h5_ffn.py").is_file():
            if __package__:
                from . import h5_ffn
            else:
                import h5_ffn
            validate = getattr(h5_ffn, api)
        for case in group["valid"] + group["invalid"]:
            with self.subTest(case=case["case"]):
                record, output_digest = prepare(case)
                if validate is None:
                    continue  # Exercise all data and mutations even on RED.
                if "error" in case:
                    with self.assertRaises(ValueError) as result:
                        validate(record)
                    self.assertEqual(str(result.exception), case["error"])
                else:
                    report = validate(record)
                    if output_digest is not None:
                        self.assertEqual(report["output_sha256"], output_digest)
                    for key, expected in case["expect"].items():
                        self.assertEqual(json.dumps(report[key], sort_keys=True, allow_nan=False),
                                         json.dumps(expected, sort_keys=True, allow_nan=False), key)
        if validate is None:
            self.fail(MISSING)

    def test_complete_ordered_boundary_and_full_outputs(self):
        self.check_cases("validate_case", case_input, CASES["boundary"])

    def test_captured_then_all_weights_and_separate_fenced_controls(self):
        self.check_cases("validate_executor_evidence", evidence_input, CASES["evidence"])


if __name__ == "__main__":
    unittest.main()

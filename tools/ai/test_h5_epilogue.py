#!/usr/bin/env python3
"""H5.2D.RED: python3 -B tools/ai/test_h5_epilogue.py -v

Offline contract for h5_epilogue.py. validate_case(record) replays a synthetic
W8A8 primitive against exact, ordered binary32 and a plain method-6 reference.
The separate diagnostic taps do NOT extend that RPC's reply. validate_executor_evidence(record)
checks the forced FP32 variant on the synchronous C pair, including its clocks,
finite policy and disjoint accounting. Neither API establishes board execution.
Both return the tested report fields or raise ValueError with the exact reason.
"""

import json
import math
import struct
import unittest
from copy import deepcopy
from pathlib import Path

if __package__:
    from . import test_h5_mapping as synthetic, test_h5_session as session
else:
    import test_h5_mapping as synthetic, test_h5_session as session


HERE = Path(__file__).resolve().parent
CASES = synthetic.fixture("epilogue_cases.json")
MISSING = "unsupported: tools/ai/h5_epilogue.py missing"
ZERO = "00000000"


def number(bits):
    return struct.unpack(">f", bytes.fromhex(bits))[0]


def f32(value):
    try:
        return struct.unpack(">f", struct.pack(">f", value))[0]
    except OverflowError:
        return math.copysign(math.inf, value)


def word(value):
    # The payload of an invalid operation isn't an output contract. Normalize
    # diagnostic NaNs only; no non-finite result may ever be published.
    return "7fc00000" if math.isnan(value) else struct.pack(">f", value).hex()


def operands(source):
    # Independent scalar oracle. Runs are sparse, group-relative, with implicit
    # +0.0 X and signed zero W. X packing uses two distinct rounded operations
    # before round-to-nearest-even; the biased code of a missing X is 128.
    x, w = {}, {}
    for row in source["x"]:
        peak = max(abs(number(bits)) for _, _, bits in row["runs"])
        dx = f32(peak / 127)
        inv = f32(1 / dx) if dx else 0.0
        codes = {}
        row["codes"] = []
        for start, count, bits in row["runs"]:
            code = 128 + round(f32(number(bits) * inv))
            row["codes"].append(code)
            codes.update(dict.fromkeys(range(start, start + count), code))
        x[row["group"], row["token"]] = (dx, codes)
    for row in source["w"]:
        weights = {k: value for start, count, value in row["runs"] for k in range(start, start + count)}
        w[row["group"], row["channel"]] = (number(row["dw"]), weights, sum(weights.values()))
    return x, w


def tile_capture(op, shape, tile, m0, n0, x, w):
    mr, nr = min(32, shape["m"] - m0), min(64, shape["n"] - n0)
    groups, failures = [], []
    acc = [0.0] * (mr * nr)
    for g, k0 in enumerate(range(0, shape["k"], 2048)):
        activations = [x.get((g, n0 + r), (0.0, {})) for r in range(nr)]
        weights = [w.get((g, m0 + c), (0.0, {}, 0)) for c in range(mr)]
        sums = [s for _, _, s in weights] + [0] * (32 - mr)
        group = dict(group=g, k0=k0, width=min(2048, shape["k"] - k0), zero_point=128,
                     dx=[word(d) for d, _ in activations] + [ZERO] * (64 - nr),
                     dw=[word(d) for d, _, _ in weights] + [ZERO] * (32 - mr),
                     sum_w=sums, bias=[128 * s for s in sums], raw=[], corrected=[],
                     scale=[], term=[], acc=[], finite=True)
        for r, (dx, codes) in enumerate(activations):
            for c, (dw, weights_k, total) in enumerate(weights):
                index = r * mr + c
                raw = sum(codes.get(k, 128) * q for k, q in weights_k.items())
                dot = raw - 128 * total
                scale = f32(dx * dw)
                term = f32(f32(dot) * scale)
                acc[index] = f32(acc[index] + term)
                group["raw"].append(raw)
                group["corrected"].append(dot)
                for name, value in (("scale", scale), ("term", term), ("acc", acc[index])):
                    group[name].append(word(value))
                    if not math.isfinite(value) and (not failures or failures[-1][:4] != (r // 4, g, r, c)):
                        failures.append((r // 4, g, r, c, name))
                        group["finite"] = False
        groups.append(group)
    first = None
    if failures:
        # finish_w8 iterates four-token strips, then groups, then rows and
        # lanes. A later group with a smaller flat index must not win.
        _, g, r, c, stage = min(failures)
        first = dict(op_id=op, tile=tile, group=g, index=(n0 + r) * shape["m"] + m0 + c, stage=stage)
    return dict(op_id=op, tile=tile, m0=m0, n0=n0, mr=mr, nr=nr, groups=groups), first


def primitive_input(case):
    suite = CASES["primitive"]
    record = deepcopy(suite["record"])
    vector = suite["vectors"][case["vector"]]
    m, k, n = vector["shape"]
    op = record["op_id"] = vector["op_id"]
    shape = record["shape"] = dict(m=m, k=k, n=n, last_m=(m - 1) % 32 + 1, last_k=(k - 1) % 2048 + 1,
                                   last_n=(n - 1) % 32 + 1, last_pack_n=(n - 1) % 64 + 1,
                                   padded_m=(m + 31) & -32, padded_n=(n + 63) & -64, y_stride=4 * m)
    source = record["source"] = deepcopy(vector["source"])
    x, w = operands(source)
    output, tiles, stores = [ZERO] * (n * m), [], []
    # One resident panel. Accumulator readout order is M32 slab, N64 pack;
    # the materialized output is instead packed token-major [N,M].
    for m0 in range(0, m, 32):
        for n0 in range(0, n, 64):
            tile, first = tile_capture(op, shape, len(tiles), m0, n0, x, w)
            tiles.append(tile)
            mr, values = tile["mr"], tile["groups"][-1]["acc"]
            for r in range(tile["nr"]):
                start = (n0 + r) * m + m0
                output[start:start + mr] = values[r * mr:(r + 1) * mr]
                stores.append([4 * start, 4 * mr])
            if first:
                break
        if first:
            break
    # On error the diagnostic store set may include a failed tile. Publication,
    # a success tag, checked count and a cached result are all forbidden.
    if first:
        output = []
    result = dict(status=4 if first else 0, tag=None if first else "HMI1", checked=len(output), output=output)
    record["method6"] = dict(synthetic.BASELINE["routes"]["m6"]["body"], **result)
    record["method6"].update(op_id=op, m=m, k=k, n=n)
    record["tap"] = dict(version=1, timed=False, tiles=tiles)
    candidate = record["candidate"]
    candidate.update(deepcopy(result), op_id=op, tiles=deepcopy(tiles), stores=stores, sticky=first,
                     finite=first is None, published_bytes=4 * len(output),
                     guards=["a5" * 128, "5a" * 128])
    return synthetic.apply_case(record, case)


def profile(op, start, packs, tail):
    # Synthetic native-us observations. Aggregate each slab's issue batch and
    # finish calls; never assign a fraction of a timer tick to a single tile.
    tick = start

    def span(duration):
        nonlocal tick
        tick += duration
        return [tick - duration, tick]

    pack = span(20 * packs)
    slabs = []
    for _ in range(240):
        slab = dict(w_stage=span(5), stage_sync=span(1), hmx_issue=span(4), drain_sync=span(1))
        begin = tick
        slab.update(hvx=span(10), finite=span(3), tail=span(tail))
        slab["epilogue"] = [begin, tick]
        slabs.append(slab)
    counters = dict(x_pack_calls=packs, w_stage_calls=240, hmx_kernel_calls=240 * packs,
                    epilogue_calls=240 * packs, sync_calls=480, x_pack_us=20 * packs,
                    w_stage_us=1200, hmx_issue_us=960, hmx_sync_us=480, epilogue_us=3120 + 240 * tail,
                    hvx_us=2400, finite_us=720, tail_us=240 * tail, dma_calls=0, dma_bytes=0)
    return dict(op_id=op["op_id"], dispatch=op["dispatch"], epilogue="hvx-fp32-v2", device="cdsp",
                checked=op["checked"], sticky=None, x_pack=pack, slabs=slabs, counters=counters), tick


def evidence_input(case):
    record = deepcopy(CASES["evidence"]["record"])
    # Retain the C trace (including its two independent plain method-6
    # readbacks) as the common transport/precision contract. D's selection
    # and actual per-op implementation are separate from that generic family.
    executor = record["executor"] = session.executor_input({})
    n = case.get("tokens", 256)
    if n != 256:
        executor["tokens"] = n
        executor["turns"][0] = session.turn(executor, 0, 3, 0, n, [8388608])
    turn = executor["turns"][0]
    turn["returned_ns"] = record["host"]["rpc_wait"][1]
    record["host"]["checked"] = 2 * n * 7680
    resources = turn["resources"]
    steps = resources["steps"]
    tick = steps["hmx_lock"]["at_us"]
    record["profiles"] = []
    for op in turn["ops"]:
        observation, tick = profile(op, tick, (n + 63) // 64, int(n % 64 != 0))
        record["profiles"].append(observation)
    # Allow 400us unattributed in the locked window. Keep the C grant,
    # drain, release and host deadline observations consistent with the end.
    end = steps["execute"]["at_us"] = tick + 400
    shift = end + 10 - steps["safe_point"]["at_us"]
    for name in ("safe_point", "drain", "hmx_unlock", "crm_release", "hvx_unlock", "hmx_down", "hvx_down", "destroy"):
        steps[name]["at_us"] += shift
    resources.update(release_requested_us=end + 5, idle_us=end + 110)
    turn["completion"]["elapsed_ticks"] = resources["idle_us"]
    return synthetic.apply_case(record, case)


class H5EpilogueTests(unittest.TestCase):
    def test_hand_calculated_intermediates(self):
        # Fixed words in the fixture are independent of both implementations.
        # Exercise them on RED, including the two integer-to-f32 tie directions.
        for vector, witnesses in CASES["primitive"]["golden"].items():
            record = primitive_input({"vector": vector})
            for sample in witnesses:
                with self.subTest(vector=vector, sample=sample["at"]):
                    tile, row, lane = sample["at"]
                    capture = record["tap"]["tiles"][tile]
                    i = row * capture["mr"] + lane
                    actual = [[g["dx"][row], g["dw"][lane], g["sum_w"][lane], g["bias"][lane],
                               g["raw"][i], g["corrected"][i], g["scale"][i], g["term"][i], g["acc"][i]]
                              for g in capture["groups"]]
                    self.assertEqual(actual, sample["groups"])
                    index = (capture["n0"] + row) * record["shape"]["m"] + capture["m0"] + lane
                    self.assertEqual(record["method6"]["output"][index], sample["groups"][-1][-1])

    def test_bias_rounding_and_nonassociative_witnesses(self):
        tail = primitive_input({"vector": "tail"})
        self.assertEqual(tail["source"]["x"][0]["codes"], [128, 130, 130, 128, 126, 126, 255])
        grouped = primitive_input({"vector": "down"})
        groups = grouped["tap"]["tiles"][0]["groups"]
        terms = [number(g["term"][0]) for g in groups]
        self.assertEqual(math.fsum(terms), 4.0)
        self.assertEqual(number(groups[-1]["acc"][0]), 3.0)
        # Replacing a separately rounded product and add with an FMA leaves
        # a nonzero residual even though the method-6 accumulator is +0.
        rounding = primitive_input({"vector": "rounding"})
        g0, g1 = rounding["tap"]["tiles"][0]["groups"][:2]
        self.assertEqual(g1["acc"][0], ZERO)
        self.assertEqual(number(g0["acc"][0]) + g1["corrected"][0] * number(g1["scale"][0]), -(2 ** -21))

    def check_cases(self, api, prepare, cases):
        validate = None
        if (HERE / "h5_epilogue.py").is_file():
            if __package__:
                from . import h5_epilogue
            else:
                import h5_epilogue
            validate = getattr(h5_epilogue, api)
        for case in cases:
            with self.subTest(case=case["case"]):
                record = prepare(case)
                if validate is None:
                    continue  # Resolve every mutation on RED before the intended failure.
                if "error" in case:
                    with self.assertRaises(ValueError) as result:
                        validate(record)
                    self.assertEqual(str(result.exception), case["error"])
                else:
                    report = validate(record)
                    for key, expected in case["expect"].items():
                        self.assertEqual(json.dumps(report[key], sort_keys=True, allow_nan=False),
                                         json.dumps(expected, sort_keys=True, allow_nan=False), key)
        if validate is None:
            self.fail(MISSING)

    def test_method6_taps_and_exact_fp32(self):
        group = CASES["primitive"]
        self.check_cases("validate_case", primitive_input, group["valid"] + group["invalid"])

    def test_device_sticky_first_failure_and_publication(self):
        group = CASES["sticky"]
        for case in group["valid"]:
            with self.subTest(case=case["case"]):
                record = primitive_input(case)
                self.assertEqual(record["candidate"]["sticky"], case["expect"]["first_failure"])
                tile = record["tap"]["tiles"][-1]
                g = tile["groups"][case["expect"]["first_failure"]["group"]]
                self.assertIn(case["nonfinite_word"], g["acc"])
        self.check_cases("validate_case", primitive_input, group["valid"] + group["invalid"])

    def test_executor_variant_and_disjoint_wall_accounting(self):
        group = CASES["evidence"]
        self.check_cases("validate_executor_evidence", evidence_input, group["valid"] + group["invalid"])


if __name__ == "__main__":
    unittest.main()

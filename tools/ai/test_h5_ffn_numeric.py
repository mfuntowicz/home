#!/usr/bin/env python3
"""H5.2F.NUM RED: python3 -B tools/ai/test_h5_ffn_numeric.py -v

h5_ffn_numeric.compare_stage(stage, cpu_rows, dsp_rows) takes dense token-major
binary32 hex words. Return the six METRICS below or raise ValueError with the
specified reason. validate_evidence(record) checks two full sweeps and the
separate untimed diagnostic observations, never granting promotion. See also
test_h5_ffn_numeric_device.py for the real trace adapter. No board, model,
SDK, service, third-party packages or timing evidence in this test.
"""

import json
import math
import struct
import unittest
from fractions import Fraction

if __package__:
    from . import test_h5_ffn as cpu, test_h5_ffn_numeric_device as capture
else:
    import test_h5_ffn as cpu, test_h5_ffn_numeric_device as capture


device = capture.device
CASES = cpu.synthetic.fixture("ffn_numeric_cases.json")
TAPS = dict(zip(device.STAGES, ("u", "g", "v", "z", "d", "post", "out")))
ZERO = "00000000"


def width(stage):
    return cpu.HIDDEN if stage in ("W1", "W3", "swiglu") else cpu.WIDTH


def challenges():
    spec = CASES["source"]
    src = cpu.source(8)
    for i, bits in spec["gamma"]:
        src["norms"]["ffn_norm"]["weight"][i] = bits
    for default, changes in spec["rows"]:
        row = [default] * cpu.WIDTH
        for i, bits in changes:
            row[i] = bits
        src["layer_input"].append(row)
        src["operator_update"].append([ZERO] * cpu.WIDTH)
        src["residual"].append(row.copy())
    src["weights"]["W1"]["rows"].append(spec["signed_gate"])
    return src


def vector(case):
    rows = [[ZERO] * width(case["stage"]) for _ in range(case["tokens"])]
    for t, c, bits in case.get("cpu", []):
        rows[t][c] = bits
    observed = [row.copy() for row in rows]
    for t, c, bits in case.get("changes", []):
        observed[t][c] = bits
    return cpu.synthetic.apply_case(dict(cpu=rows, dsp=observed), case)


def metrics(ref, actual, tokens):
    # Independent generator for finite positive cases. Rows of a compact
    # synthetic panel recur cyclically; account for the uneven last cycle.
    first = None
    peak = 0.0
    rr, aa, ra, diff = [], [], [], []
    for t, (expected, observed) in enumerate(zip(ref, actual)):
        count = 1 + (tokens - t - 1) // len(ref)
        if first is None:
            for i, (x, y) in enumerate(zip(expected, observed)):
                if cpu.word(x) != cpu.word(y):
                    first = dict(token=t, channel=i)
                    break
        err = [abs(x - y) for x, y in zip(expected, observed)]
        peak = max(peak, max(err))
        diff.append(count * math.fsum(e * e for e in err))
        rr.append(count * math.fsum(x * x for x in expected))
        aa.append(count * math.fsum(y * y for y in observed))
        ra.append(count * math.fsum(x * y for x, y in zip(expected, observed)))
    norm = math.sqrt(math.fsum(rr))
    return dict(compared_words=tokens * len(ref[0]), finite=True, first_divergence=first, max_abs_error=peak,
                relative_l2=math.sqrt(math.fsum(diff)) / norm if norm else 0.0,
                cosine=min(1.0, math.fsum(ra) / (norm * math.sqrt(math.fsum(aa)))) if norm else 1.0)


def evidence_bytes():
    # Distinct signed matrices for every layer, and a one-ULP final change
    # carried through from the post-norm branch. The CPU and DSP digests
    # intentionally differ. Repeat and rotation must match the DSP digest.
    n = device.TOKENS
    turns, diagnostics = [], []
    for layer in range(24):
        src = cpu.source(layer)
        if not layer:
            input_hash = cpu.digest([list(map(cpu.number, row)) for row in src["residual"]], n)
        values = cpu.forward(src)[0]
        stages = {stage: dict(compared_words=n * width(stage), finite=True, max_abs_error=0.0,
                              relative_l2=0.0, cosine=1.0, first_divergence=None) for stage in device.STAGES}
        for stage in ("post_ffn_norm", "residual_add"):
            ref = values[TAPS[stage]]
            observed = [ref[0].copy(), *ref[1:]]
            observed[0][7] += 2 ** -18
            stages[stage] = metrics(ref, observed, n)
        binding = dict(layer=layer, input_sha256=input_hash, output_sha256=cpu.digest(observed, n))
        turns.append(dict(binding, cpu_sha256=cpu.digest(ref, n), **stages["residual_add"]))
        diagnostics.append(dict(binding, timed=False, stages=stages))
    sweep = [turns[8], *turns]
    # Serialize once, then decode independent inputs (no aliased dictionaries
    # across layers, pilot, diagnostics or repeat when applying mutations).
    record = dict(CASES["evidence"]["record"], model_sha256=device.MODEL, primary=sweep, repeat=sweep,
                  diagnostic=[diagnostics[8], *diagnostics])
    return json.dumps(record, separators=(",", ":"), allow_nan=False).encode()


def cancelled(op, in_flight):
    # Synthetic 936-byte method-17 completion, not a successful output or
    # a claim of induced board revocation. Include the final drain point.
    spec = CASES["cancellation"]
    reply = bytearray(936)
    issued = op if in_flight else op - 1
    struct.pack_into("<II", reply, 120, spec["status"], op)
    struct.pack_into("<6I", reply, 744, *([2 * issued, issued, 0] * 2))
    struct.pack_into("<iIIIQ", reply, 768, 0, spec["release_bound_us"], op + 1, 7, 100)
    struct.pack_into("<Qi", reply, 640, 100 + spec["release_bound_us"], 0)
    return capture.completion(reply)


class H5FFNNumericTests(unittest.TestCase):
    def rejected(self, reason, fn, *args, **kwargs):
        with self.assertRaises(ValueError) as failure:
            fn(*args, **kwargs)
        self.assertEqual(str(failure.exception), reason)

    def compare_metrics(self, report, expected):
        for field in capture.METRICS:
            if field in ("relative_l2", "cosine"):
                self.assertTrue(math.isclose(report[field], expected[field], rel_tol=1e-12, abs_tol=0), field)
            else:
                self.assertEqual(report[field], expected[field], field)
        json.dumps(report, allow_nan=False)

    def test_exact_packing_and_adversarial_sources(self):
        spec = CASES["source"]
        values, packs, partials = cpu.forward(challenges())
        shared = packs["shared"][0][0]
        self.assertEqual(shared["dx"], spec["shared"]["dx"])
        self.assertEqual(shared["codes"][:18], spec["shared"]["codes"])
        signed = partials["W1"][0][-1]
        self.assertEqual((signed["raw"], signed["corrected"]), (-32513, -32385))
        peak = spec["shifted_peak"]
        row = values["u"][0].copy()
        row[peak["channel"]] = cpu.number(peak["word"])
        shifted = cpu.pack([row])[0][0]
        self.assertEqual(shifted["dx"], peak["dx"])
        for i, code in peak["codes"]:
            self.assertEqual(shifted["codes"][i], code, i)
        for group in packs["shared"][2] + packs["down"][2]:
            self.assertEqual(group["dx"], ZERO)
            self.assertTrue(all(q == 128 for q in group["codes"]))
        self.assertNotEqual(packs["shared"][3][0]["dx"], ZERO)  # epsilon dominates but no flush-to-zero
        self.assertEqual([g["width"] for g in packs["down"][0]], spec["group_widths"])
        tail = packs["down"][0][-1]
        self.assertEqual(dict(k0=tail["k0"], width=tail["width"], dx=tail["dx"], first_code=tail["codes"][0],
                              last_code=tail["codes"][-1], last_word=cpu.word(values["z"][0][-1])), spec["tail"])
        self.assertGreater(abs(values["z"][0][-1]), max(map(abs, values["z"][0][:-1])))

    def test_release_before_every_stage_and_inside_swiglu(self):
        for op, stage in enumerate(device.STAGES, 1):
            with self.subTest(before=stage):
                capture.check_completion(cancelled(op, False), 0, revoked_before=op)
        op = device.STAGES.index("swiglu") + 1
        capture.check_completion(cancelled(op, True), 0, revoked_before=op, in_swiglu=True)
        for case in CASES["cancellation"]["invalid"]:
            with self.subTest(case=case["case"]):
                row = cpu.synthetic.apply_case(cancelled(op, True), case)
                self.rejected(case["error"], capture.check_completion, row, 0, revoked_before=op, in_swiglu=True)

    def test_dense_numeric_stage_comparison(self):
        try:
            compare = capture.validator().compare_stage
        except ValueError as error:
            compare = None
            missing = str(error)
        spec = CASES["vectors"]
        for case in spec["valid"] + spec["invalid"]:
            with self.subTest(case=case["case"]):
                data = vector(case)
                args = case["stage"], data["cpu"], data["dsp"]
                if "error" in case:
                    if compare:
                        self.rejected(case["error"], compare, *args)
                else:
                    expected = metrics(*([[*map(cpu.number, row)] for row in rows] for rows in args[1:]), case["tokens"])
                    self.assertEqual(expected["first_divergence"], case["first"])
                    self.assertEqual(expected["max_abs_error"], case["max_abs_error"])
                    if compare:
                        self.compare_metrics(compare(*args), expected)

        src = challenges()
        values, packs, _ = cpu.forward(src)
        alternate = list(cpu.fp64(src, packs))  # signed dots and libm, rounded once at observation
        self.assertEqual(tuple(CASES["limits"]), device.STAGES)
        for stage, key in TAPS.items():
            with self.subTest(stage=stage):
                reference = values[key]
                observed = [list(map(cpu.f32, token[key])) for token in alternate]
                expected = metrics(reference, observed, len(reference))
                limits = CASES["limits"][stage]
                for field in ("max_abs_error", "relative_l2"):
                    self.assertLessEqual(expected[field], limits[field])
                if compare:
                    self.compare_metrics(compare(stage, cpu.words(reference), cpu.words(observed)), expected)
                    self.check_limits(compare, stage, limits)

        for case in CASES["faults"]:
            stage = case["stage"]
            with self.subTest(stage=stage, fault=case["fault"]):
                ref = values[TAPS[stage]]
                bad = cpu.forward(src, case["fault"])[0][TAPS[stage]]
                peak = max(abs(x - y) for row, wrong in zip(ref, bad) for x, y in zip(row, wrong))
                self.assertGreater(peak, CASES["limits"][stage]["max_abs_error"])
                if compare:
                    self.rejected("MaxAbsError " + stage, compare, stage, cpu.words(ref), cpu.words(bad))
        if compare is None:
            self.fail(missing)

    def check_limits(self, compare, stage, limits):
        # Exactly representable operands, even for decimal budgets like 3/200.
        # Isolate each boundary, then advance only one binary32 ULP beyond it.
        ratio = Fraction(str(limits["relative_l2"]))
        for field, base, delta in (("MaxAbsError", 64.0, limits["max_abs_error"]),
                                   ("RelativeL2", ratio.denominator / 1024, ratio.numerator / 1024)):
            ref = [[ZERO] * width(stage)]
            ref[0][-1] = cpu.word(base)
            observed = [ref[0].copy()]
            observed[0][-1] = cpu.word(base + delta)
            report = compare(stage, ref, observed)
            self.assertEqual((report["max_abs_error"], report["relative_l2"]), (delta, delta / base))
            observed[0][-1] = f"{int(observed[0][-1], 16) + 1:08x}"
            self.rejected(field + " " + stage, compare, stage, ref, observed)
        observed[0][-1] = "7f800000"
        self.rejected(f"NonFinite {stage} dsp token=0 channel={width(stage) - 1}", compare, stage, ref, observed)

    def test_repeated_sweep_and_untimed_diagnostics(self):
        try:
            validate = capture.validator().validate_evidence
        except ValueError as error:
            validate = None
            missing = str(error)
        encoded = evidence_bytes()
        spec = CASES["evidence"]
        for case in spec["valid"] + spec["invalid"]:
            with self.subTest(case=case["case"]):
                record = cpu.synthetic.apply_case(json.loads(encoded), case)
                if "error" in case:
                    if validate:
                        self.rejected(case["error"], validate, record)
                else:
                    runs = record["primary"]
                    self.assertEqual([r["layer"] for r in runs], device.LAYERS)
                    self.assertEqual(len({r["output_sha256"] for r in runs}), 24)
                    self.assertTrue(all(r["cpu_sha256"] != r["output_sha256"] for r in runs))
                    if validate:
                        report = validate(record)
                        for k, expected in case["expect"].items():
                            self.assertEqual(report[k], expected, k)
        if validate is None:
            self.fail(missing)
        # Relaxing equivalence must not exclude unchanged implementations.
        # Reconstruct the original exact CPU observations for every turn.
        exact = json.loads(encoded)
        for primary, repeat, diagnostic in zip(exact["primary"], exact["repeat"], exact["diagnostic"]):
            for row in (primary, repeat, *diagnostic["stages"].values()):
                row.update(first_divergence=None, max_abs_error=0.0, relative_l2=0.0, cosine=1.0)
            for row in (primary, repeat, diagnostic):
                row["output_sha256"] = primary["cpu_sha256"]
        self.assertTrue(validate(exact)["repeat_verified"])

        # Matching repeats are not enough if two layers replay one result.
        stale = json.loads(encoded)
        for key in ("primary", "repeat", "diagnostic"):
            stale[key][24]["output_sha256"] = stale[key][23]["output_sha256"]
        self.rejected("WeightCoverage", validate, stale)

        # For real vectors the L2 budget already implies a tighter cosine
        # bound. Test the independent evidence gate on a forged roll-up.
        floor = CASES["limits"]["residual_add"]["min_cosine"]
        for key in ("primary", "repeat"):
            record = json.loads(encoded)
            record[key][-1]["cosine"] = math.nextafter(floor, -math.inf)
            self.rejected("Cosine residual_add", validate, record)

        for stage, limits in CASES["limits"].items():
            def check_metric(field, value, reason):
                with self.subTest(stage=stage, field=field, value=value):
                    record = json.loads(encoded)
                    row = record["diagnostic"][24]["stages"][stage]
                    if value is None:
                        del row[field]
                    else:
                        row[field] = value
                    self.rejected(reason + " " + stage, validate, record)

            for field in capture.METRICS:
                check_metric(field, None, "MissingMetric")
            for field, reason in (("max_abs_error", "MaxAbsError"), ("relative_l2", "RelativeL2")):
                check_metric(field, math.nextafter(limits[field], math.inf), reason)
                check_metric(field, math.nan, "InvalidMetric")
            check_metric("cosine", -math.inf, "InvalidMetric")


if __name__ == "__main__":
    unittest.main()

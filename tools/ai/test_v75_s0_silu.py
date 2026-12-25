#!/usr/bin/env python3
"""S0.RED: python3 -B tools/ai/test_v75_s0_silu.py -v

Also run with --source MNN_ROOT to reconcile the pinned files and generator,
and --fault state to expose the 512 wrong selections without a candidate.
No network, SDK, model weights, hardware or changes to the engine are needed.
The host half affine is NOT a Qfloat model. Physical lanes, V75 conversion,
subnormal handling and QF16 parity need independent S1 observations.

Offline tools/ai/v75_s0_silu.py contract:
  validate_provenance(mnn) -> {index_lut, slope, bias} as padded 128-byte
  little-endian word tables. Reject bad metadata or tables with ValueError.
  backport(up, gate) takes equally long nonempty contiguous byte memoryviews
  of little-endian FP32, even at unaligned offsets. Return a list of integer
  tuples in Lane order, one per element, or ValueError at the first bad lane.
  No partial publication. No reference, fault flag or thresholds supplied.

The input grid and learned8 words are adapted from MNN, Copyright [2018]
[Alibaba Group], Apache-2.0. See fixtures/v75/s0_silu.json for attribution,
changes, redistribution requirements and the SHA-256 of LICENSE.txt.
"""

import ast
from bisect import bisect_right
from collections import namedtuple
from copy import deepcopy
import ctypes
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

if __package__:
    from . import test_h5_ffn as cpu
else:
    import test_h5_ffn as cpu

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CASE = json.loads((HERE / "fixtures/v75/s0_silu.json").read_text(encoding="utf-8"))
MNN, HOST = CASE["mnn"], CASE["host"]
MNN_PIN = "9538e88e23e1203665f2b886fb01bde0ee7a0f2abc768665d16766d63d259868"
SWEEP, BOUNDED = HOST["half_sweep"], HOST["mnn_product"]
EDGES, STATES = HOST["segment_edges"], HOST["state_edges"]
TABLES = {k: [int(x, 16) for x in v] if k != "index_lut" else v for k, v in MNN["tables"].items()}
PAIRS = list(zip(TABLES["slope"], TABLES["bias"], strict=True))
Lane = namedtuple("Lane", "up16 gate16 state segment silu16 product16 out32")
F16, U16 = struct.Struct("<e"), struct.Struct("<H")
F32, U32 = struct.Struct("<f"), struct.Struct("<I")

# Keep the independent fixtures and negative controls runnable on RED. Absence
# of either entry is an explicit test failure, never a successful fallback.
api = None
if (HERE / "v75_s0_silu.py").is_file():
    if __package__:
        from . import v75_s0_silu as api
    else:
        import v75_s0_silu as api


def check_pin():
    encoded = json.dumps(MNN, sort_keys=True, separators=(",", ":")).encode()
    if sha256(encoded).hexdigest() != MNN_PIN:
        raise ValueError("Pinned MNN attribution, source digests or tables changed")


def check_files(root, pins):
    for name, digest in pins.items():
        if sha256((root / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"SourceDigestMismatch: {name}")


def check_source(root):
    check_pin()
    check_files(root, MNN["sha256"])
    htp = root / "source/backend/hexagon/htp-ops-lib"
    source = (htp / "src/dsp/pwl.cc").read_text(encoding="utf-8")
    script = (htp / "tools/pwl_search.py").read_text(encoding="utf-8")
    # Only execute after checking the exact script digest. -I excludes its
    # directory from the module path. -B leaves the source snapshot untouched.
    output = subprocess.check_output([sys.executable, "-I", "-B", "tools/pwl_search.py", "--variant",
                                      "learned8", "--function", "silu", "--check", "--emit-c"], cwd=htp, text=True)
    print(output, end="")
    (mapping,) = re.findall(r"^LEARNED8_INDEX_LUT: .*? = (\(.*\))$", script, re.M)
    (edges,) = re.findall(r"^LEARNED8_SILU_EDGES: .*? = (\([^)]*\))", script, re.M)
    if list(ast.literal_eval(edges)) != EDGES:
        raise ValueError("GeneratorIntervals")
    for key, words in TABLES.items():
        (deployed,) = re.findall(r"HTP_OPS_PWL_TABLE\(\s*htp_ops_silu_learned_" + key + r"\s*,([^)]*)\)", source)
        if key == "index_lut":
            generated = list(ast.literal_eval(mapping))
        else:
            (body,) = re.findall(r"uint16_t silu_" + key + r"\[8\] = \{([^}]+)\}", output)
            generated = [int(x, 0) for x in body.split(",")]
        if generated != words or [int(x, 0) for x in deployed.split(",")] != words:
            raise ValueError(f"GeneratedDeployedMismatch: {key}")
    print(f"MNN {MNN['commit']}: {len(MNN['sha256'])} digests; generated == deployed == fixture")


def strict_control(tmp):
    # A disposable ABI bridge, not another implementation of expNeg4. Invoke
    # the actual host Zig function on live W1/W3 words, including signed zeros.
    src = tmp / "control.zig"
    src.write_text('''const ops = @import("ops");
export fn swiglu(up: [*]f32, gate: [*]const f32, n: usize) u8 {
    ops.swiGlu(up[0..n], gate[0..n]) catch |err| return if (err == error.NonFinite) 1 else 2;
    return 0;
}
''', encoding="utf-8")
    lib = tmp / "control.so"
    zig = os.environ.get("ZIG", str(Path.home() / ".zig/latest/zig"))
    subprocess.run([zig, "build-lib", "-dynamic", "-OReleaseFast", "--dep", "ops", f"-Mroot={src}",
                    "-OReleaseFast", f"-Mops={ROOT / 'src/engine/ops.zig'}", f"-femit-bin={lib}"], cwd=tmp, check=True)
    run = ctypes.CDLL(str(lib)).swiglu
    run.argtypes = (ctypes.POINTER(ctypes.c_float), ctypes.POINTER(ctypes.c_float), ctypes.c_size_t)
    run.restype = ctypes.c_uint8
    return run


def half(word):
    return F16.unpack(U16.pack(word))[0]


def hbits(x):
    return U16.unpack(F16.pack(x))[0]


def fbits(x):
    return U32.unpack(F32.pack(x))[0]


def fp64(x):
    if x >= 0:
        return x / (1 + math.exp(-x))
    e = math.exp(x)
    return x * e / (1 + e)


def oracle(up, gate, i):
    for name, value in (("gate", gate), ("up", up)):
        if not math.isfinite(value):
            raise ValueError(f"NonFinite {name} lane={i}")
    for name, value in (("gate", gate), ("up", up)):
        if abs(value) >= 65520:
            raise ValueError(f"HalfOverflow {name} lane={i}")
    u, g = hbits(up), hbits(gate)
    x = half(g)
    a = abs(x)
    if a >= 8:
        state = segment = -1
        y = 0 if x < 0 else a
    else:
        # Independent magnitude cuts, never the high-byte encoder or its LUT.
        state = bisect_right(STATES, a) - 1
        segment = bisect_right(EDGES, a) - 1
        m, b = PAIRS[segment]
        positive = half(hbits(a * half(m) + half(b)))
        y = half(hbits(positive - a)) if x < 0 else positive
    product = half(u) * y
    if abs(product) >= 65520:
        raise ValueError(f"HalfOverflow product lane={i}")
    z = hbits(product)
    return Lane(u, g, state, segment, hbits(y), z, fbits(half(z)))


def compare(expected, observed):
    if type(observed) is not list or len(observed) != len(expected):
        raise ValueError("TraceCoverage")
    for i, (ref, row) in enumerate(zip(expected, observed)):
        if not isinstance(row, tuple) or len(row) != len(ref):
            raise ValueError(f"TraceShape lane={i}")
        for name, word, actual in zip(Lane._fields, ref, row):
            if type(actual) is not int or actual != word:
                raise ValueError(f"{name} lane={i}: expected {word:#x}, got {actual!r}")


def check_mapping(tables):
    # Direct 16-pair check plus both signs of every active input. This is the
    # only bit encoder in the test. Even a numerically invisible error counts.
    direct = [(tables["slope"][s], tables["bias"][s]) for s in tables["index_lut"]]
    mismatches = 0
    for bits in range(0x4800):
        a = half(bits)
        raw = max(0, (bits >> 8) - 48)
        state = raw // 2 if raw < 16 else raw - 8
        if state != bisect_right(STATES, a) - 1:
            raise ValueError(f"StateMismatch bits={bits:#06x}")
        if direct[state] != PAIRS[bisect_right(EDGES, a) - 1]:
            mismatches += 2
    if mismatches:
        raise ValueError(f"CoefficientMismatch: {mismatches} signed half inputs")


def witness(fault):
    if fault in ("state", "coefficient"):
        tables = deepcopy(TABLES)
        if fault == "state":
            tables["index_lut"][11] = 4
        else:
            tables["slope"][0] ^= 1
        check_mapping(tables)
        return
    pairs = [(2., -1.), (1., 8.), (3.25, 0.25048828125)]
    reference = [oracle(u, g, i) for i, (u, g) in enumerate(pairs)]
    bad = reference.copy()
    if fault == "lanes":
        bad[0], bad[2] = bad[2], bad[0]
    elif fault == "threshold":
        # Applying the last segment at +8 also rounds to 8. Output-only
        # comparisons cannot detect the wrong branch at this exact endpoint.
        bad[1] = bad[1]._replace(state=15, segment=7)
    elif fault == "operands":
        other = oracle(-1., 2., 0)  # gate * SiLU(up), retaining a correct tap
        bad[0] = bad[0]._replace(product16=other.product16, out32=other.out32)
    elif fault in ("sign", "conversion"):
        i = 0 if fault == "sign" else 2
        up, g = pairs[i]
        m, b = PAIRS[bad[i].segment]
        product = abs(g) * half(m)
        if fault == "conversion":
            product = half(hbits(product))  # unwanted round before adding bias
        y = hbits(product + half(b))  # omit reflection for the negative gate
        z = hbits(up * half(y))
        bad[i] = bad[i]._replace(silu16=y, product16=z, out32=fbits(half(z)))
    else:
        raise SystemExit(f"Unknown fault: {fault}")
    compare(reference, bad)


def packed(values):
    return struct.pack(f"<{len(values)}f", *values)


def guarded(payload, skew):
    # Bounds are the view, not the padded backing store. Poison outside the
    # slice catches code that treats its backing object as a full last vector.
    start = 128 + skew
    return memoryview(b"\xff" * start + payload + b"\xff" * 128)[start:start + len(payload)]


def batch(up, gate, skew=0):
    expected = [oracle(u, g, i) for i, (u, g) in enumerate(zip(up, gate, strict=True))]
    if api is not None:
        compare(expected, api.backport(guarded(packed(up), skew), guarded(packed(gate), 2 * skew)))
    return expected


def report(label, rows):
    # Stream (input identity, predicted, reference). Signed bias, not mean
    # absolute error. Bins are disjoint, with inclusive upper endpoints.
    bins = [0] * 5
    bias = squares = norm = 0.
    peak = -1.
    for where, got, ref in rows:
        error = got - ref
        if not math.isfinite(error):
            raise ValueError(f"NonFiniteMetric: {where}")
        bias += error
        squares += error * error
        norm += ref * ref
        bins[bisect_right((1e-5, .001, .008, .08), abs(error))] += 1
        if abs(error) > peak:
            peak, worst = abs(error), where
    print(label, "max_abs", peak, "worst", worst, "relative_l2", math.sqrt(squares / norm),
          "bias", bias / sum(bins), "bins(<1e-5,<.001,<.008,<.08,rest)", bins)
    return peak, worst


class SiluTests(unittest.TestCase):
    def test_pinned_tables_and_deliberate_faults(self):
        check_pin()
        check_mapping(TABLES)
        self.assertEqual(SWEEP["state_11_to_4_mismatches"], 512)
        for fault, reason in (("state", "CoefficientMismatch: 512 "), ("coefficient", "CoefficientMismatch: 26624 "),
                              ("sign", "silu16 lane=0"), ("threshold", "state lane=1"), ("lanes", "up16 lane=0"),
                              ("operands", "product16 lane=0"), ("conversion", "silu16 lane=2")):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "^" + reason):
                witness(fault)

    def test_required_validator_and_backport(self):
        if api is None:
            self.fail("unsupported: tools/ai/v75_s0_silu.py missing (validate_provenance, backport)")
        for name in ("validate_provenance", "backport"):
            self.assertTrue(callable(getattr(api, name, None)), f"unsupported: missing {name}")
        tables = api.validate_provenance(deepcopy(MNN))
        self.assertEqual(set(tables), set(TABLES))
        for key, words in TABLES.items():
            self.assertIs(type(tables[key]), bytes)
            self.assertEqual(tables[key], struct.pack("<32I", *words, *([0] * (32 - len(words)))))
        for key, replacement in (("commit", "9cb231e23b"), ("attribution", ""), ("license", "MIT"),
                                 ("redistribution", ""), ("changes", "")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                api.validate_provenance(dict(deepcopy(MNN), **{key: replacement}))
        for path in MNN["sha256"]:
            bad = deepcopy(MNN)
            bad["sha256"][path] = "0" * 64
            with self.subTest(path=path), self.assertRaises(ValueError):
                api.validate_provenance(bad)
        for key, i, replacement in (("index_lut", 11, 4), ("index_lut", 0, False),
                                    ("slope", 0, "387e"), ("bias", 7, "aa32")):
            bad = deepcopy(MNN)
            bad["tables"][key][i] = replacement
            with self.subTest(key=key, i=i), self.assertRaises(ValueError):
                api.validate_provenance(bad)
        view = memoryview(packed([1., 2.]))
        for up, gate in ((view[:0], view[:0]), (view[:4], view), (view[:7], view[:7]), (view[::2], view[:4])):
            with self.assertRaises(ValueError):
                api.backport(up, gate)

    def test_strict_zig_and_w2_capture(self):
        check_files(ROOT, CASE["strict"]["sha256"])
        values, packs, _ = cpu.forward(cpu.source(8))
        with tempfile.TemporaryDirectory() as work:
            run = strict_control(Path(work))
            row = ctypes.c_float * cpu.HIDDEN
            for u, g, z in zip(values["v"], values["g"], values["z"], strict=True):
                up, gate = row(*u), row(*g)
                status = run(up, gate, cpu.HIDDEN)
                self.assertEqual(status, 0)
                self.assertEqual(bytes(gate), packed(g))
                self.assertEqual(bytes(up), packed(z))
            four = ctypes.c_float * 4
            up = four(1, 1, 1, 1)
            self.assertEqual(run(up, four(-8, -0., 4.9921875, 2), 4), 0)
            self.assertEqual(list(map(cpu.word, up)), ["bb2fd1ef", "80000000", "409eac28", "3fe17bea"])
            self.assertNotEqual(up[0], fp64(-8))
            self.assertNotEqual(up[0], half(oracle(1, -8, 0).silu16))
            self.assertEqual(run(four(), four(0, 0, 0, -math.inf), 4), 1)
            self.assertEqual(run(four(math.nan), four(), 4), 1)
            self.assertEqual(run(four(2), four(cpu.number("7f7fffff")), 4), 1)
        digest = sha256()
        for groups in packs["down"]:
            for group in groups:
                digest.update(U32.pack(int(group["dx"], 16)))
                digest.update(bytes(group["codes"]))
        capture = dict(layer=8, tokens=len(values["g"]), status=status, w2_pack=digest.hexdigest())
        for key, tap in (("gate", "g"), ("up", "v"), ("product", "z"), ("down", "d"), ("output", "out")):
            capture[key] = cpu.digest(values[tap], capture["tokens"])
        self.assertEqual(capture, CASE["strict"]["capture"])
        for u, g in zip(values["v"], values["g"], strict=True):
            rows = batch(u, g)
            self.product_bounds(u, g, rows)
        report("synthetic layer 8", (([t, i, cpu.word(u), cpu.word(g)], half(oracle(u, g, i).product16), u * fp64(g))
               for t, (ups, gates) in enumerate(zip(values["v"], values["g"]))
               for i, (u, g) in enumerate(zip(ups, gates))))

    def test_finite_sweep_and_redistribution(self):
        self.assertEqual(SWEEP["max_abs_limit"], .008)
        finite = [b for b in range(65536) if b & 0x7c00 != 0x7c00]
        self.assertEqual(len(finite), SWEEP["finite"])
        active = saturated = 0
        ones = [1.] * 64

        def sweep():
            nonlocal active, saturated
            for start in range(0, len(finite), 64):
                gates = [half(b) for b in finite[start:start + 64]]
                rows = batch(ones, gates)
                for x, row in zip(gates, rows):
                    active += row.state != -1
                    saturated += row.state == -1
                    yield row.gate16, half(row.silu16), fp64(x)
                # 37 is coprime to 63488; 37*i+13 never preserves i mod 64.
                perm = [half(finite[(37 * i + 13) % len(finite)]) for i in range(start, start + 64)]
                batch(ones, perm, 1)

        peak, word = report("finite half", sweep())
        self.assertEqual((active, saturated), (SWEEP["active"], SWEEP["saturated"]))
        self.assertLessEqual(peak, SWEEP["max_abs_limit"])
        self.assertEqual(f"{word:04x}", SWEEP["worst_gate16"])
        self.assertAlmostEqual(peak, SWEEP["max_abs"], delta=1e-14)

    def reject(self, up, gate, reason):
        with self.assertRaises(ValueError) as failure:
            for i, ((u,), (g,)) in enumerate(zip(F32.iter_unpack(up), F32.iter_unpack(gate), strict=True)):
                oracle(u, g, i)
        self.assertEqual(str(failure.exception), reason)
        if api is not None:
            with self.assertRaises(ValueError) as failure:
                api.backport(guarded(up, 1), guarded(gate, 3))
            self.assertEqual(str(failure.exception), reason)

    def test_all_exceptional_halves_and_first_bad_lane(self):
        inf = nan = 0
        for bits in range(65536):
            if bits & 0x7c00 != 0x7c00:
                continue
            # Preserve the sign and all payloads, including signaling NaNs,
            # instead of round-tripping them through a Python float first.
            payload = bits & 1023
            raw = U32.pack(((bits & 0x8000) << 16) | 0x7f800000 | (payload << 13))
            inf += payload == 0
            nan += payload != 0
            self.reject(F32.pack(0), raw, "NonFinite gate lane=0")
            self.reject(raw, F32.pack(-8), "NonFinite up lane=0")
        self.assertEqual((inf, nan), (SWEEP["infinities"], SWEEP["nans"]))
        self.assertEqual(inf + nan + SWEEP["finite"], 65536)
        for sign in (-1, 1):
            for x in (65520., 65536., cpu.number("7f7fffff")):
                self.reject(F32.pack(0), F32.pack(sign * x), "HalfOverflow gate lane=0")
                self.reject(F32.pack(sign * x), F32.pack(-8), "HalfOverflow up lane=0")
            self.reject(F32.pack(sign * 63), F32.pack(1040), "HalfOverflow product lane=0")
        self.reject(F32.pack(math.nan), F32.pack(65520), "NonFinite up lane=0")
        self.reject(F32.pack(math.inf), U32.pack(0x7f800001), "NonFinite gate lane=0")
        self.reject(packed([1.] * 63 + [2., math.nan]), packed([2.] * 63 + [65504., math.inf]),
                    "HalfOverflow product lane=63")
        self.reject(packed([1.] * 64 + [math.inf]), packed([-65504.] * 65), "NonFinite up lane=64")

    def product_bounds(self, ups, gates, rows):
        # |SiLU'| <= 1 + |x| exp(-|x|) <= 1 + 1/e. The half rounding
        # floor is half the smallest subnormal, not a pure relative bound.
        for i, (u, g, row) in enumerate(zip(ups, gates, rows, strict=True)):
            uh, gh = half(row.up16), half(row.gate16)
            target = fp64(g)
            rounded = uh * fp64(gh)
            conversion = abs(u - uh) * abs(target) + 1.5 * abs(uh) * abs(g - gh)
            activation = abs(uh) * SWEEP["max_abs_limit"]
            last = max(2 ** -25, (abs(rounded) + activation) * 2 ** -11)
            got = half(row.product16)
            self.assertLessEqual(abs(got - rounded), activation + last, i)
            self.assertLessEqual(abs(got - u * target), conversion + activation + last, i)

    def test_known_answers_and_independent_product_budget(self):
        ups, gates, expected = [], [], []
        for u, g, y, z, out in HOST["known_words"]:
            ups.append(cpu.number(u))
            gates.append(cpu.number(g))
            expected.append((int(y, 16), int(z, 16), int(out, 16)))
        rows = batch(ups, gates)
        self.assertEqual([r[-3:] for r in rows], expected)
        self.product_bounds(ups, gates, rows)
        self.assertTrue(any(abs(half(r.product16) - u * fp64(g)) > .08 for r, u, g in zip(rows, ups, gates)))

    def test_fp32_crossings_ties_and_both_signs(self):
        values, nearest = [], []
        for edge in EDGES:
            stop = hbits(edge)
            for low in range(max(stop - 1, 0), stop + 1):
                a, b = half(low), half(low + 1)
                mid = fbits((a + b) / 2)
                for bit, expected in ((fbits(a), low), (mid - 1, low), (mid, low + (low & 1)),
                                      (mid + 1, low + 1), (fbits(b), low + 1)):
                    for sign in (0, 0x8000):
                        values.append(F32.unpack(U32.pack(bit | (sign << 16)))[0])
                        nearest.append(expected | sign)
        ones = [1.] * len(values)
        self.assertEqual([r.gate16 for r in batch(ones, values)], nearest)
        self.assertEqual([r.up16 for r in batch(values, ones)], nearest)

    def test_tail_lengths_and_lane_markers(self):
        for n in HOST["lengths"]:
            with self.subTest(n=n):
                ups = [half(0x2800 + i) for i in range(n)]
                gates = [((19 * i + 3) % 257 - 128) / 16 for i in range(n)]
                rows = batch(ups, gates)
                self.product_bounds(ups, gates, rows)
                order = list(range(1, n, 2)) + list(range(0, n, 2))
                shuffled = batch([ups[i] for i in order], [gates[i] for i in order], 3)
                compare([rows[i] for i in order], shuffled)

    def test_exact_bounded_mnn_product(self):
        # The grid is exactly dyadic in f32. Only the +/- .01f injections
        # need explicit FP32 rounding. Do not copy the unary extra inputs.
        ups = [-8 + 16 * ((37 * i) % 8193) / 8192 for i in range(8193)]
        gates = [-12 + 24 * i / 8192 for i in range(8193)]
        gates[:195] = [cpu.f32(i / 4 + cpu.f32(d)) for i in range(-32, 33) for d in (-.01, 0., .01)]
        self.assertEqual(sha256(packed(ups)).hexdigest(), BOUNDED["up_sha256"])
        self.assertEqual(sha256(packed(gates)).hexdigest(), BOUNDED["gate_sha256"])
        self.assertEqual(BOUNDED["max_abs_limit"], .08)
        rows = batch(ups, gates, 1)
        self.product_bounds(ups, gates, rows)
        for domain in ("fp32", "fp16"):
            def errors():
                for i, (up, gate, row) in enumerate(zip(ups, gates, rows)):
                    u, g = (up, gate) if domain == "fp32" else (half(row.up16), half(row.gate16))
                    yield (i, cpu.word(up), cpu.word(gate)), half(row.product16), u * fp64(g)
            peak, where = report("MNN " + domain, errors())
            self.assertEqual(where[0], BOUNDED[f"worst_{domain}_lane"])
            if domain == "fp32":
                self.assertLessEqual(peak, BOUNDED["max_abs_limit"])


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--source":
        check_source(Path(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--fault":
        try:
            witness(sys.argv[2])
        except ValueError as error:
            raise SystemExit(f"S0 RED: {error}") from error
        raise AssertionError(f"accepted false backport: {sys.argv[2]}")
    else:
        unittest.main()

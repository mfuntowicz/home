#!/usr/bin/env python3
"""S1.RED: python3 -B tools/ai/test_v75_s1_primitives.py -v

--fault NAME exposes one false claim. --inputs prints only the forced challenges.
--capture TRACE.json --pins BUILD.json replays a device response offline. The
separate build pins are the embedded build_id (SHA-256 of build inputs), loaded
host and skeleton SHA-256, and linked disassembly SHA-256. No self-issued pins.

v75.s1.primitives.v1: one build/route/lock, normalized codegen paths (dataflow,
not packet order), ordered rows with device inputs and outputs, and independent
failure controls. Words are unsigned integers in memory order, not JSON floats.
Expected words come from this test, never the respondent. An unexpected flush,
layout or Qfloat bit is a deviation to investigate, not an accepted tolerance.
An offline match cannot authenticate the board, lock or disassembly. Keep the
raw RPC, build, lock and loaded-image evidence with the reviewed capture.
"""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import struct
import sys
import unittest

if __package__:
    from . import h5_session_runner as wire
else:
    import h5_session_runner as wire


CASE = wire.capture.load(Path(__file__).with_name("fixtures") / "v75/s1_primitives.json")
SELECTOR = CASE["selector"]
SYNTHETIC = {k: sha256(("S1.RED synthetic " + k).encode()).hexdigest()
             for k in ("build_id", "loaded_host_sha256", "loaded_skeleton_sha256", "disassembly_sha256")}
DEVICE = None
require, same = wire.require, wire.same
F16, U16 = struct.Struct("<e"), struct.Struct("<H")
F32, U32 = struct.Struct("<f"), struct.Struct("<I")


def half(word):
    return F16.unpack(U16.pack(word))[0]


def hbits(x):
    if abs(x) >= 65520:
        return 0xfc00 if x < 0 else 0x7c00
    return U16.unpack(F16.pack(x))[0]


def fbits(x):
    return U32.unpack(F32.pack(x))[0]


def qfloat_to_half(word):
    # Rev. AB §4.6: signed fraction and an implied low one, not an IEEE
    # hidden leading one. Decode only; no host FMA models the QF operations.
    signed = word - 65536 if word & 0x8000 else word
    return hbits(math.ldexp(2 * (signed >> 5) + 1, (word & 31) - 25))


def columns(rows):
    return [[int(value, 16) for value in column] for column in zip(*rows, strict=True)]


def vector(values):
    return [values[i % len(values)] for i in range(64)]


def lookups():
    entries = [int(x, 16) for x in CASE["lookup"]["sentinels"]]
    table = [((0xa000 + i) << 16) | (entries[i] if i < 16 else 0xc000 + i) for i in range(32)]
    for name in ("split", "duplicate"):
        indices = []
        for i in range(64):
            lo = hi = i % 16
            if name == "split":
                hi = 0xb0 | ((lo + 1 + 3 * (i // 16)) % 16)
                lo |= 0x40
            indices.append(lo | hi << 8)
        # Rt=0 selects the first bank and the low half of each WORD. The
        # nomatch form ignores the upper nibble of each source byte.
        yield name, dict(rt=0, table32=table, indices16=indices), dict(
            table_mod128=0, lo16=[entries[x & 15] for x in indices],
            hi16=[entries[(x >> 8) & 15] for x in indices])


def conversions():
    spec = CASE["conversion"]
    lanes = list(range(64))
    orders = [lanes, lanes[::2] + lanes[1::2], lanes[::-1], [(13 * i) % 64 for i in lanes], None]
    for name, ids in zip(spec["order"], orders, strict=True):
        if ids is None:
            singles, narrow = columns(spec["narrow_positive_f32_h16"])
            wide = [int(x, 16) for x in spec["widen_positive_h16"]]
            singles += [x | 0x80000000 for x in singles]
            narrow += [x | 0x8000 for x in narrow]
            wide += [x | 0x8000 for x in wide]
        else:
            singles = [fbits(1 + i / 64) for i in ids]
            narrow = [0x3c00 + 16 * i for i in ids]
            wide = [0xc000 + 13 * i for i in ids]
        # Check the two raw register layouts before the inverse permutations.
        # Widen an independent input: two inverse mistakes can round-trip.
        packed = [x for pair in zip(narrow[:32], narrow[32:], strict=True) for x in pair]
        restored = [fbits(half(x)) for x in wide]
        yield name, dict(src32=singles, src16=wide), dict(
            raw16=packed, narrow16=narrow, raw_lo32=restored[::2], raw_hi32=restored[1::2], wide32=restored)


def reflection():
    magnitudes, positive = columns(CASE["reflection"]["magnitude_positive16"])
    gates = vector([m | sign for m in magnitudes for sign in (0, 0x8000)])
    positive = vector([p for p in positive for _ in range(2)])
    masks = dict(finite16=[], negative16=[], inside16=[], difference16=[], selected16=[])
    for word, p in zip(gates, positive, strict=True):
        x = half(word)
        finite = math.isfinite(x)
        negative, inside = 0 > x, 8 > abs(x)
        diff = hbits(half(p) - abs(x)) if finite and inside else 0
        if not finite:
            selected = word  # Invalid raw diagnostic lane, never a successful output.
        elif inside:
            selected = diff if negative else p
        else:
            selected = 0 if negative else word
        for key, value in (("finite16", finite), ("negative16", negative), ("inside16", inside)):
            masks[key].append(0xffff if value else 0)
        masks["difference16"].append(diff)
        masks["selected16"].append(selected)
    return "reflect", dict(gate16=gates, positive16=positive), masks


def probes():
    yield from lookups()
    yield from conversions()
    spec = CASE["qfloat"]
    a, b, c, mul, add, product, result, _, _ = map(vector, columns(spec["cases"]))
    yield "affine", dict(a16=a, b16=b, c16=c), dict(mul_q16=mul, add_q16=add, mul_h16=product, add_h16=result)
    raw, converted = map(vector, columns(spec["convert_q16_h16"]))
    yield "qf-convert", dict(q16=raw), dict(h16=converted)
    yield reflection()


def failures():
    for name, edits, status, operand, first, phase in CASE["failures"]["cases"]:
        inputs = dict(gate=[0x41000000] * 128, up=[0x3f800000] * 128, returned=None,
                      force_unavailable=name == "unsupported", cancel_after=64 if name == "cancel-after-64" else None)
        for lane, field, word in edits:
            if field == "returned":
                inputs[field] = [lane, int(word, 16)]
            else:
                inputs[field][lane] = int(word, 16)
        digest = sha256(struct.pack("<128I", *inputs["up"])).hexdigest()
        yield name, inputs, dict(requested=SELECTOR, selected=None if inputs["force_unavailable"] else SELECTOR,
                                 fallback=None, status=status, operand=operand, first_lane=first, rejected_at=phase,
                                 published_bytes=0, commits=0, up_before_sha256=digest, up_after_sha256=digest)


def request():
    def inputs(rows):
        return [dict(name=name, inputs=data) for name, data, _ in rows]
    return dict(schema=CASE["schema"], requested=SELECTOR, rows=inputs(probes()), failures=inputs(failures()))


def synthetic():
    # Disposable observations only. Never read a build identity from the
    # evidence itself, or let this control masquerade as measured evidence.
    rows = [dict(name=name, inputs=inputs, outputs=outputs, thread=13, serial=i)
            for i, (name, inputs, outputs) in enumerate(probes(), 2)]
    rejected = [dict(name=name, inputs=inputs, outputs=outputs) for name, inputs, outputs in failures()]
    return dict(schema=CASE["schema"], kind="synthetic", promoted=False, build=SYNTHETIC.copy(),
                requested=SELECTOR, selected=SELECTOR, device="cdsp", arch=75, hvx_bytes=128, fallback=None,
                codegen=deepcopy(CASE["codegen"]), lock=dict(thread=13, acquired=1, released=len(rows) + 2,
                                                            acquire_rc=0, release_rc=0), rows=rows, failures=rejected)


def compare_words(name, observed, expected):
    wire.fields(observed, " ".join(expected), "IncompleteOutputs " + name)
    for key, words in expected.items():
        actual = observed[key]
        label = f"{name}.{key}"
        if type(words) is int:
            same(actual, words, label)
            continue
        require(type(actual) is list and len(actual) == len(words), "LaneCount " + label)
        for lane, (got, want) in enumerate(zip(actual, words)):
            if type(got) is not int or got != want:
                raise ValueError(f"{label} lane={lane} expected={want:#x} got={got!r}")


def validate(record, pins, kind):
    wire.fields(record, "schema kind promoted build requested selected device arch hvx_bytes fallback codegen lock rows failures")
    wire.mapping._expect(record, dict(schema=CASE["schema"], kind=kind, promoted=False), "WrongEvidence")
    wire.fields(pins, " ".join(SYNTHETIC), "IncompleteBuildPins")
    wire.fields(record["build"], " ".join(SYNTHETIC), "IncompleteBuild")
    for key in SYNTHETIC:
        require(kind == "synthetic" or pins[key] != SYNTHETIC[key], "SyntheticBuild")
        same(record["build"][key], wire.digest(pins[key]), "BuildMismatch " + key)
    wire.mapping._expect(record, dict(requested=SELECTOR, selected=SELECTOR, device="cdsp", arch=75, fallback=None),
                         "WrongRoute")
    same(record["hvx_bytes"], 128, "WrongHVXWidth")
    same(record["codegen"], CASE["codegen"], "CodegenMismatch")
    lock = wire.fields(record["lock"], "thread acquired released acquire_rc release_rc")
    wire.mapping._expect(lock, dict(acquire_rc=0, release_rc=0), "LockFailure")
    owner, previous, release = (wire.uint(lock[key]) for key in ("thread", "acquired", "released"))
    require(owner != 0, "LockOwner")
    for key, reference in (("rows", probes()), ("failures", failures())):
        observed = wire.mapping._array(record[key], "MissingRows")
        for row, (name, inputs, outputs) in zip(observed, reference, strict=True):
            fields = "name inputs outputs" + (" thread serial" if key == "rows" else "")
            wire.fields(row, fields, "IncompleteRow " + name)
            same(row["name"], name, "RowOrder " + name)
            same(row["inputs"], inputs, "InputMismatch " + name)
            if key == "failures":
                same(row["outputs"], outputs, "InvalidFailure " + name)
                continue
            same(row["thread"], owner, "LockOwner")
            serial = wire.uint(row["serial"])
            require(previous < serial < release, "OutsideLock")
            previous = serial
            compare_words(name, row["outputs"], outputs)


def mutations(record):
    """One independent change per claim; keep unrelated outputs correct."""
    rows = {r["name"]: r for r in record["rows"]}
    bad = {r["name"]: r["outputs"] for r in record["failures"]}
    split, edges = rows["split"], rows["edges"]["outputs"]
    pair, packed = split["outputs"], rows["contiguous"]["outputs"]
    affine, reflect = rows["affine"]["outputs"], rows["reflect"]["outputs"]
    code = record["codegen"]
    yield "build-id", record["build"], "build_id", "0" * 64, "BuildMismatch build_id"
    yield "stale-skeleton", record["build"], "loaded_skeleton_sha256", "0" * 64, "BuildMismatch loaded_skeleton_sha256"
    yield "cpu", record, "device", "cpu", "WrongRoute"
    yield "wrong-arch", record, "arch", 79, "WrongRoute"
    yield "width", record, "hvx_bytes", 64, "WrongHVXWidth"
    yield "fallback", record, "fallback", "strict", "WrongRoute"
    yield "unlocked", split, "serial", record["lock"]["acquired"], "OutsideLock"
    yield "wrong-thread", rows["affine"], "thread", 14, "LockOwner"
    yield "ieee-disabled", code["macros"], "__HVX_IEEE_FP__", 0, "CodegenMismatch"
    yield "fused-opcode", code["paths"], "affine", ["Vx.hf+=vmpy(Vu.hf,Vv.hf)"], "CodegenMismatch"
    yield "unaligned", pair, "table_mod128", 64, "split.table_mod128"
    halves = [w & 0xffff for w in split["inputs"]["table32"][:16]]
    contiguous = list(struct.unpack("<32I", struct.pack("<16H96x", *halves)))
    yield "contiguous-halves", split["inputs"], "table32", contiguous, "InputMismatch split"
    yield "swapped-pair", split, "outputs", dict(pair, lo16=pair["hi16"], hi16=pair["lo16"]), "split.lo16 lane=0"
    yield "high-byte", pair["hi16"], 63, pair["lo16"][63], "split.hi16 lane=63"
    yield "lost-lane", pair, "hi16", pair["hi16"][:-1], "LaneCount split.hi16"
    yield "wrong-half", pair["lo16"], 15, split["inputs"]["table32"][15] >> 16, "split.lo16 lane=15"
    yield "duplicate-only", record["rows"], 0, rows["duplicate"], "RowOrder split"
    yield "missing-deal", packed, "narrow16", packed["raw16"], "contiguous.narrow16 lane=1"
    yield "hidden-interleave", packed, "raw16", packed["narrow16"], "contiguous.raw16 lane=1"
    yield "swapped-widen", packed, "raw_lo32", packed["raw_hi32"], "contiguous.raw_lo32 lane=0"
    yield "negative-zero", edges["narrow16"], 32, 0, "edges.narrow16 lane=32"
    yield "underflow", edges["narrow16"], 5, 1, "edges.narrow16 lane=5"
    yield "flush-narrow", edges["narrow16"], 7, 0, "edges.narrow16 lane=7"
    yield "flush-widen", edges["wide32"], 1, 0, "edges.wide32 lane=1"
    yield "tie", edges["narrow16"], 19, 0x3c01, "edges.narrow16 lane=19"
    yield "clip-overflow", edges["narrow16"], 27, 0x7bff, "edges.narrow16 lane=27"
    yield "ieee-product", affine["mul_q16"], 0, 0x3c00, "affine.mul_q16 lane=0"
    yield "premature-conversion", affine, "add_q16", affine["add_h16"], "affine.add_q16 lane=0"
    rounded, fused = columns(CASE["qfloat"]["cases"])[-2:]
    yield "rounded-product", affine, "add_h16", vector(rounded), "affine.add_h16 lane=0"
    yield "generic-fma", affine, "add_h16", vector(fused), "affine.add_h16 lane=0"
    yield "qf-reinterpret", rows["qf-convert"]["outputs"], "h16", rows["qf-convert"]["inputs"]["q16"], "qf-convert.h16 lane=1"
    yield "negative-zero-mask", reflect["negative16"], 1, 0xffff, "reflect.negative16 lane=1"
    yield "reflection", reflect["difference16"], 3, 1, "reflect.difference16 lane=3"
    yield "eight-inclusive", reflect["inside16"], 18, 0xffff, "reflect.inside16 lane=18"
    yield "negative-eight", reflect["selected16"], 19, 0x4800, "reflect.selected16 lane=19"
    yield "hidden-nan", reflect["finite16"], 26, 0xffff, "reflect.finite16 lane=26"
    yield "forced-strict", bad["unsupported"], "selected", "strict", "InvalidFailure unsupported"
    yield "silent-success", bad["unsupported"], "status", "ok", "InvalidFailure unsupported"
    yield "published-before-failure", bad["gate-nan"], "published_bytes", 4, "InvalidFailure gate-nan"
    yield "cancel-commit", bad["cancel-after-64"], "commits", 1, "InvalidFailure cancel-after-64"
    yield "up-overwritten", bad["up-overflow"], "up_after_sha256", "0" * 64, "InvalidFailure up-overflow"
    yield "lost-first-error", bad["up-nan"], "first_lane", 32, "InvalidFailure up-nan"
    yield "post-conversion-only", bad["gate-inf"], "rejected_at", "returned", "InvalidFailure gate-inf"
    yield "product-clipped", bad["product-overflow"], "status", "ok", "InvalidFailure product-overflow"
    yield "unchecked-return", bad["returned-nan"], "status", "ok", "InvalidFailure returned-nan"


def check_exact_fma(a, b, c, fused):
    """All eight diagnostic residuals are exactly representable in binary16."""
    def units(word):
        # Decode in multiples of the smallest subnormal without using host FP.
        exponent = (word >> 10) & 31
        require(exponent != 31, "Nonfinite FMA diagnostic")
        n = word & 1023
        if exponent:
            n = (1024 + n) << (exponent - 1)
        return -n if word & 0x8000 else n

    # Multiply in 2^-48 units before adding c. No intermediate rounding.
    expected, remainder = divmod(units(a) * units(b) + (units(c) << 24), 1 << 24)
    require(remainder == 0, "Inexact FMA diagnostic")
    got = units(fused)
    if got != expected:
        raise ValueError(f"FMA {fused:#06x}: expected {expected} units of 2^-24, got {got}")


class PrimitiveControls(unittest.TestCase):
    def test_sentinels_and_lane_markers(self):
        split, duplicate = lookups()
        entries = {int(word, 16) for word in CASE["lookup"]["sentinels"]}
        self.assertEqual(len(entries), 16)
        for row in (split, duplicate):
            for key in ("lo16", "hi16"):
                self.assertEqual(len(row[2][key]), 64)
                self.assertEqual(set(row[2][key]), entries)
        self.assertTrue(all(a != b for a, b in zip(split[2]["lo16"], split[2]["hi16"], strict=True)))
        self.assertEqual(duplicate[2]["lo16"], duplicate[2]["hi16"])
        for name, data, out in conversions():
            self.assertEqual(len(data["src32"]), 64)
            self.assertEqual(len(data["src16"]), 64)
            if name != "edges":
                self.assertEqual(len(set(out["narrow16"])), 64)
                self.assertEqual(len(set(out["wide32"])), 64)
            self.assertEqual(out["narrow16"], [hbits(F32.unpack(U32.pack(x))[0]) for x in data["src32"]])

    def test_qfloat_discriminators(self):
        q = CASE["qfloat"]
        for raw, converted in q["convert_q16_h16"]:
            self.assertEqual(qfloat_to_half(int(raw, 16)), int(converted, 16))
        for row in q["cases"]:
            a, b, c, mul, add, product, result, rounded, fused = (int(s, 16) for s in row)
            self.assertEqual((qfloat_to_half(mul), qfloat_to_half(add)), (product, result))
            exact = half(a) * half(b)
            self.assertEqual(hbits(half(hbits(exact)) + half(c)), rounded)
            self.assertEqual(hbits(exact + half(c)), fused)
        # A single cancellation lane must separate all three paths.
        self.assertTrue(any(len(set(row[-3:])) == 3 for row in q["cases"]))

    def test_exact_fma_residuals(self):
        for row in CASE["qfloat"]["cases"]:
            check_exact_fma(*(int(word, 16) for word in (*row[:3], row[-1])))
        # (1+2^-10)(1-2^-11)-1 = 8184 * 2^-24. This is a NORMAL
        # half: exponent field 3, significand 2046, spacing 4 * 2^-24.
        with self.assertRaisesRegex(ValueError, r"^FMA 0x1ff8: expected 8184 units of 2\^-24, got 130560$"):
            check_exact_fma(0x3c01, 0x3bff, 0xbc00, 0x1ff8)

    def test_false_claims(self):
        record = synthetic()
        validate(record, SYNTHETIC, "synthetic")
        for name, obj, key, replacement, reason in mutations(record):
            original, obj[key] = obj[key], replacement
            try:
                with self.subTest(fault=name), self.assertRaisesRegex(ValueError, "^" + re.escape(reason)):
                    validate(record, SYNTHETIC, "synthetic")
            finally:
                obj[key] = original
        record["kind"] = "measured"
        with self.assertRaisesRegex(ValueError, "^SyntheticBuild$"):
            validate(record, SYNTHETIC, "measured")


class DeviceProbe(unittest.TestCase):
    def test_forced_v75_probe(self):
        if DEVICE is None:
            self.fail("unsupported: forced v75-s1-primitives has no device reply; synthetic controls cannot satisfy S1")
        trace, pins = DEVICE
        validate(wire.capture.load(trace), wire.capture.load(pins), "measured")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fault")
    parser.add_argument("--inputs", action="store_true")
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--pins", type=Path)
    args, unittests = parser.parse_known_args()
    if args.inputs:
        print(json.dumps(request(), allow_nan=False, separators=(",", ":")))
        sys.exit(0)
    if args.fault:
        damaged = synthetic()
        for fault, target, key, value, _ in mutations(damaged):
            if fault == args.fault:
                target[key] = value
                try:
                    validate(damaged, SYNTHETIC, "synthetic")
                except ValueError as error:
                    raise SystemExit(f"S1 RED: {error}") from error
                raise AssertionError(f"Accepted false claim: {fault}")
        parser.error("Unknown fault: " + args.fault)
    if args.capture or args.pins:
        if not args.capture or not args.pins:
            parser.error("--capture and --pins must be supplied together")
        DEVICE = args.capture, args.pins
    unittest.main(argv=[sys.argv[0], *unittests])

#!/usr/bin/env python3
"""S2.RED: python3 -B tools/ai/test_v75_s2_learned8.py -v

Learned8Controls runs offline. --inputs emits challenges only. --fault NAME
exposes a false claim. Without a capture, exercise the actual hmx_session CLI
under qemu-aarch64 with no DSP_LIBRARY_PATH, before any library/device access.

Replay: --capture TRACE.json --pins PINS.json --reference REFERENCE.json
The external pins are {build, s1, reference_sha256}; build and s1 have S1's
four build keys. REFERENCE contains schema, s1 (the S1 capture), affine and
product (independent ordered primitive words; columns in the fixture), strict
and converted (unmodified NUM control input hashes and silu32 taps). TRACE
contains build, dispatch, lookup, tables, paths, rows, failures and runs in
challenge order. All tensor words are unsigned integers in memory order.
Retain raw RPC, loaded-image, primitive, lock and codegen evidence separately;
normalized replay cannot itself establish hardware execution or provenance.

The MNN input grid is adapted from Copyright [2018] [Alibaba Group], Apache-2.0;
see fixtures/v75/s0_silu.json and fixtures/v75/mnn/LICENSE.txt. S0 host IEEE
arithmetic is only a disposable negative-control source, NEVER a QF16 oracle.
"""

import argparse
from bisect import bisect_right
from copy import deepcopy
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
    from . import test_v75_s0_silu as s0, test_v75_s1_primitives as s1
else:
    import test_v75_s0_silu as s0, test_v75_s1_primitives as s1


wire, cpu = s1.wire, s0.cpu
require, same = wire.require, wire.same
half, hbits, fbits = s0.half, s0.hbits, s0.fbits
FIXTURES = Path(__file__).with_name("fixtures") / "v75"
CASE = wire.capture.load(FIXTURES / "s2_learned8.json")
SELECTOR, STRICT, CONVERTED, ROUNDTRIP = (CASE[k] for k in ("selector", "strict", "converted", "roundtrip"))
ARMS = ("ffn", CONVERTED, SELECTOR, ROUNDTRIP)
DEVICE = None
GUARD = sha256(b"\xa5" * 512).hexdigest()


def single(word):
    return s0.F32.unpack(s0.U32.pack(word))[0]


def digest(words):
    return sha256(struct.pack(f"<{len(words)}I", *words)).hexdigest()


def panel(up, gate):
    return dict(up32=list(map(fbits, up)), gate32=list(map(fbits, gate)))


def bounded():
    up = [-8 + 16 * ((37 * i) % 8193) / 8192 for i in range(8193)]
    gate = [-12 + 24 * i / 8192 for i in range(8193)]
    gate[:195] = [cpu.f32(i / 4 + cpu.f32(d)) for i in range(-32, 33) for d in (-.01, 0., .01)]
    data = panel(up, gate)
    for key in ("up", "gate"):
        same(digest(data[key + "32"]), s0.BOUNDED[key + "_sha256"], "MNNInputMismatch")
    return data


def matched():
    data = {k: v[:cpu.HIDDEN] for k, v in bounded().items()}
    # Distinguish input narrowing from mere final rounding on BOTH operands.
    data["up32"][:4] = [0x3f801000, 0x3f801001, 0x80000000, 0xbf803000]
    data["gate32"][:4] = [0x40ffefff, 0x40fff000, 0x80000000, 0xbf933333]
    return data


def panels():
    data = matched()
    for arm in ARMS:
        yield "matched-" + arm, arm, data
    up, gate = zip(*(row[:2] for row in s0.HOST["known_words"]))
    yield "known", SELECTOR, dict(up32=[int(x, 16) for x in up], gate32=[int(x, 16) for x in gate])
    yield "mnn", SELECTOR, bounded()
    # Include the S0 W1/W3 signed replay, not real model weights or activations.
    ref = s0.CASE["strict"]["capture"]
    values = cpu.forward(cpu.source(ref["layer"]))[0]
    for key, tap in (("up", "v"), ("gate", "g")):
        same(cpu.digest(values[tap], ref["tokens"]), ref[key], "WrongPilot " + key)
    for i, (u, g) in enumerate(zip(values["v"], values["g"], strict=True)):
        yield f"pilot-{i}", SELECTOR, panel(u, g)
    edges = []
    for edge in s0.EDGES:
        stop = hbits(edge)
        for lo in range(max(0, stop - 1), stop + 1):
            a, b = half(lo), half(lo + 1)
            mid = fbits((a + b) / 2)
            edges.extend(single(word | sign) for word in (fbits(a), mid - 1, mid, mid + 1, fbits(b))
                         for sign in (0, 0x80000000))
    yield "gate-ties", SELECTOR, panel([1.] * len(edges), edges)
    yield "up-ties", SELECTOR, panel(edges, [1.] * len(edges))
    for n in s0.HOST["lengths"]:
        u = [half(0x2800 + i) for i in range(n)]
        g = [((19 * i + 3) % 257 - 128) / 16 for i in range(n)]
        yield f"lanes-{n}", SELECTOR, panel(u, g)
        yield f"permuted-{n}", SELECTOR, panel(u[1::2] + u[::2], g[1::2] + g[::2])
    finite = [half(b) for b in range(65536) if b & 0x7c00 != 0x7c00]
    n = len(finite)
    same(n, s0.SWEEP["finite"], "HalfCoverage")
    yield "finite", SELECTOR, panel([1.] * n, finite)
    yield "redistributed", SELECTOR, panel([1.] * n, (finite[(37 * i + 13) % n] for i in range(n)))


def failures():
    # Preserve raw signaling payloads. Each bad half must be the first error,
    # not a masked lane behind one earlier NaN in a single large transaction.
    for sign in (0, 0x80000000):
        for payload in range(1024):
            word = sign | 0x7f800000 | payload << 13
            for operand in ("gate", "up"):
                data = dict(gate=[0xc1000000], up=[0])
                data[operand][0] = word
                yield f"{operand}-{word:08x}", data, ("NonFinite", operand, 0, "original")
    for name, data, result in s1.failures():
        yield name, data, tuple(result[k] for k in ("status", "operand", "first_lane", "rejected_at"))
    for name, edits, *result in CASE["failures"]:
        data = dict(gate=[0x41000000] * 128, up=[0x3f800000] * 128)
        if name.endswith("-misaligned"):
            data[name.split("-")[0] + "_mod128"] = 4
        for i, field, word in edits:
            data[field][i] = int(word, 16)
        yield name, data, tuple(result)


def request():
    return dict(schema=CASE["schema"], requested=SELECTOR, repeats=CASE["repeats"],
                rows=[dict(name=n, requested=a, inputs=x) for n, a, x in panels()],
                failures=[dict(name=n, requested=SELECTOR, inputs=x) for n, x, _ in failures()])


def primitive_table(rows, affine):
    """Independent S1 arithmetic only: no state encoder or fused S2 outputs."""
    table = {}
    for words in wire.mapping._array(rows, "MissingPrimitive"):
        require(type(words) is list and len(words) == (7 if affine else 4), "PrimitiveShape")
        for w in words:
            wire.uint(w, 16)
        key = tuple(words[:3 if affine else 2])
        require(key not in table, "DuplicatePrimitive")
        raw = words[3:5] if affine else words[2:3]
        same(words[-len(raw):], list(map(s1.qfloat_to_half, raw)), "QfloatConversion")
        require(math.isfinite(half(words[-1])), "NonFinitePrimitive")
        table[key] = (*raw, words[-1])
    return table


def reference(path, pins):
    same(wire.capture.digest(path), wire.digest(pins["reference_sha256"]), "WrongReference")
    ref = wire.fields(wire.capture.load(path), "schema s1 affine product strict converted")
    same(ref["schema"], CASE["reference"]["schema"], "ReferenceSchema")
    s1.validate(ref["s1"], pins["s1"], "measured")
    require(pins["s1"]["build_id"] != pins["build"]["build_id"], "CandidateAsReference")
    ref["affine"] = primitive_table(ref["affine"], True)
    ref["product"] = primitive_table(ref["product"], False)
    return ref


def qlane(up, gate, ref):
    # Use S0's independent magnitude intervals, not the high-byte encoder.
    u, g = hbits(up), hbits(gate)
    x, a = half(g), g & 0x7fff
    if abs(x) >= 8:
        state = segment = mul = add = -1  # ignored speculative affine tap
        y = 0 if x < 0 else a
    else:
        state = bisect_right(s0.STATES, abs(x)) - 1
        segment = bisect_right(s0.EDGES, abs(x)) - 1
        key = (a, *s0.PAIRS[segment])
        require(key in ref["affine"], f"MissingAffine {key}")
        mul, add, positive = ref["affine"][key]
        y = hbits(half(positive) - abs(x)) if x < 0 else positive
        require(a or y == 0, "NegativeGateZero")
    require((u, y) in ref["product"], f"MissingProduct {(u, y)}")
    raw, z = ref["product"][u, y]
    return u, g, state, segment, y, z, fbits(half(z)), mul, add, raw


def columns(names, lanes):
    return dict(zip(names, map(list, zip(*lanes, strict=True)), strict=True))


def control(arm, data, ref):
    up, gate = data["up32"], data["gate32"]
    out = {}
    if arm != "ffn":
        for k, src in (("up16", up), ("gate16", gate)):
            out[k] = [hbits(single(x)) for x in src]
        up, gate = ([fbits(half(w)) for w in out[k]] for k in ("up16", "gate16"))
    if arm == ROUNDTRIP:
        return dict(out, gate_wide32=gate, out32=up)
    if ref is None:  # CPU diagnostic only. NUM uses different math on V75.
        silu = [fbits(cpu.silu(single(g))) for g in gate]
    else:
        tap = wire.fields(ref["strict" if arm == "ffn" else "converted"], "selected gate_sha256 up_sha256 silu32")
        wire.mapping._expect(tap, dict(selected=STRICT, gate_sha256=digest(gate), up_sha256=digest(up)), "StrictInput")
        silu = tap["silu32"]
        for g, w in zip(gate, silu, strict=True):
            exact = s0.fp64(single(g))
            require(abs(single(wire.uint(w, 32)) - exact) <= 1e-5 + 1e-4 * abs(exact), "StrictSiLU")
    product = [fbits(single(u) * single(y)) for u, y in zip(up, silu, strict=True)]
    if arm == CONVERTED:
        out["product16"] = [hbits(single(w)) for w in product]
        product = [fbits(half(w)) for w in out["product16"]]
    return dict(out, silu32=silu, out32=product)


def expected(name, arm, data, ref):
    if arm != SELECTOR:
        return control(arm, data, ref)
    fields = s0.Lane._fields
    if ref is not None:
        fields += ("mul_q16", "add_q16", "product_q16")

    def lanes():
        for i, (u, g) in enumerate(zip(map(single, data["up32"]), map(single, data["gate32"]), strict=True)):
            row = s0.oracle(u, g, i) if ref is None else qlane(u, g, ref)
            # Keep S0's accuracy screens independent of exact primitive parity.
            uh, gh, y, z = (half(row[j]) for j in (0, 1, 4, 5))
            exact, rounded = s0.fp64(g), uh * s0.fp64(gh)
            limit = s0.SWEEP["max_abs_limit"]
            require(abs(y - s0.fp64(gh)) <= limit, f"ActivationBudget {name} lane={i}")
            conversion = abs(u - uh) * abs(exact) + 1.5 * abs(uh) * abs(g - gh)
            activation = abs(uh) * limit
            last = max(2 ** -25, (abs(rounded) + activation) * 2 ** -11)
            require(abs(z - rounded) <= activation + last and abs(z - u * exact) <= conversion + activation + last,
                    f"ProductBudget {name} lane={i}")
            if name == "mnn":
                require(abs(z - u * exact) <= s0.BOUNDED["max_abs_limit"], f"MNNBudget lane={i}")
            yield row
    return columns(fields, lanes())


def route(arm):
    selected = STRICT if arm == "ffn" else arm
    return dict(requested=arm, selected=selected, executed=selected, fallback=None, status="OK")


def dispatch():
    return dict(requested=SELECTOR, selected=SELECTOR, default=STRICT, default_enabled=False, fallback=None,
                board="Ventuno Q", device="cdsp", arch=75, arch_ver=0x8d75, hvx_bytes=128,
                scalar=wire.M17, sizes=[112, 936], activation_rpcs=0,
                tensor_arg_bytes=0, warm_packed_weight_copy_bytes=0, host_scratch_bytes=0, cpu_tail_lanes=0)


def metadata(data, out):
    n = len(data["gate32"])
    return dict(guard_sha256=GUARD, gate_after_sha256=digest(data["gate32"]), up_after_sha256=digest(out["out32"]),
                input_bytes=[4 * n, 4 * n], published_bytes=4 * n, commits=1, padded_lanes=(-n) % 64)


def check_row(row, name, arm, data, out):
    wire.fields(row, "name route inputs outputs io", "IncompleteRow " + name)
    same(row["name"], name, "RowOrder " + name)
    same(row["route"], route(arm), "WrongRoute " + name)
    same(row["inputs"], data, "InputMismatch " + name)
    s1.compare_words(name, row["outputs"], out)
    same(row["io"], metadata(data, out), "InvalidPublication " + name)


def rejection(inputs, failure):
    status, operand, first, phase = failure
    before = digest(inputs["up"])
    return dict(requested=SELECTOR, selected=None if status == "Unsupported" else SELECTOR, fallback=None,
                status=status, operand=operand, first_lane=first, rejected_at=phase, published_bytes=0, commits=0,
                up_before_sha256=before, up_after_sha256=before, gate_after_sha256=digest(inputs["gate"]),
                guard_sha256=GUARD, completed=64 if status == "Cancelled" else 0 if first is None else first // 64 * 64)


def check_failure(row, name, data, failure):
    same(row, dict(name=name, inputs=data, outputs=rejection(data, failure)), "InvalidFailure " + name)


def check_runs(runs, data, consumed):
    previous = 0
    order = [(arm, i) for i in range(CASE["repeats"]) for arm in ARMS]
    require(type(runs) is list and len(runs) == len(order), "MissingRepeat")
    gate, fresh = digest(data["gate32"]), digest(data["up32"])
    for run, (arm, iteration) in zip(runs, order, strict=True):
        wire.fields(run, "route iteration restore_begin restore_end kernel_begin kernel_end consumed_at "
                    "gate_sha256 up_before_sha256 consumed_sha256 taps packed_w_copy_bytes")
        same(run["route"], route(arm), "WrongTimedRoute")
        same(run["iteration"], iteration, "ReplayedRun")
        same(run["taps"], False, "TimedTaps")
        same(run["packed_w_copy_bytes"], 0, "HostWeightCopy")
        same(run["gate_sha256"], gate, "GateMismatch")
        same(run["up_before_sha256"], fresh, "FreshUpRequired")
        same(run["consumed_sha256"], consumed[arm], "UnconsumedProduct")
        begin, end, start, stop, read = (wire.uint(run[k]) for k in
                                        ("restore_begin", "restore_end", "kernel_begin", "kernel_end", "consumed_at"))
        require(previous <= begin < end <= start < stop <= read, "InvalidTimingBoundary")
        previous = read


def check_dispatch(observed):
    same(observed, dispatch(), "WrongDispatch")


def check_lock(lock, observations):
    wire.fields(lock, "thread acquired released release_thread acquire_rc release_rc events")
    owner, previous, release = (wire.uint(lock[key]) for key in ("thread", "acquired", "released"))
    require(owner != 0, "LockOwner")
    wire.mapping._expect(lock, dict(acquire_rc=0, release_rc=0, release_thread=owner), "LockFailure")
    for event, label in zip(wire.mapping._array(lock["events"], "MissingStamps"), observations, strict=True):
        wire.fields(event, "name thread serial")
        wire.mapping._expect(event, dict(name=label, thread=owner), "LockOwner")
        serial = wire.uint(event["serial"])
        require(previous < serial < release, "OutsideLock")
        previous = serial


def validate(record, pins, ref):
    wire.fields(record, "schema kind promoted build dispatch lookup tables paths lock rows failures runs")
    wire.mapping._expect(record, dict(schema=CASE["schema"], kind="measured", promoted=False), "WrongEvidence")
    wire.fields(pins["build"], " ".join(s1.SYNTHETIC), "IncompleteBuildPins")
    for key, value in pins["build"].items():
        require(wire.digest(value) != s1.SYNTHETIC[key], "SyntheticBuild")
    same(record["build"], pins["build"], "BuildMismatch")
    check_dispatch(record["dispatch"])
    same(record["lookup"], CASE["lookup"], "WrongLookup")
    images = s0.api.validate_provenance(s0.MNN)
    same(record["tables"], {k: v.hex() for k, v in images.items()}, "WrongTableImage")
    same(record["paths"], s1.CASE["codegen"]["paths"], "WrongArithmetic")
    s0.check_files(FIXTURES, CASE["pins"])
    consumed = {}
    for row, (name, arm, data) in zip(wire.mapping._array(record["rows"], "MissingRows"), panels(), strict=True):
        out = expected(name, arm, data, ref)
        check_row(row, name, arm, data, out)
        if name.startswith("matched-"):
            consumed[arm] = digest(out["out32"])
    for row, case in zip(wire.mapping._array(record["failures"], "MissingFailures"), failures(), strict=True):
        check_failure(row, *case)
    check_runs(record["runs"], matched(), consumed)
    labels = [r["name"] for key in ("rows", "failures") for r in record[key]]
    labels.extend(f"{r['route']['requested']}:{r['iteration']}" for r in record["runs"])
    check_lock(record["lock"], labels)


def host_output(arm, data):
    if arm != SELECTOR:
        return control(arm, data, None)
    views = (memoryview(struct.pack(f"<{len(v)}I", *v)) for v in (data["up32"], data["gate32"]))
    return columns(s0.Lane._fields, s0.api.backport(*views))


def faults():
    for name, patch in (("default-on", dict(default_enabled=True)), ("strict-default-lost", dict(default=SELECTOR)),
                        ("cpu", dict(device="cpu")), ("not-ventuno", dict(board="simulator")),
                        ("cpu-tail", dict(cpu_tail_lanes=1)), ("activation-rpc", dict(activation_rpcs=1)),
                        ("host-copy", dict(warm_packed_weight_copy_bytes=128))):
        yield name, check_dispatch, (dict(dispatch(), **patch),), "WrongDispatch"
    lock = dict(thread=7, acquired=1, released=3, release_thread=7, acquire_rc=0, release_rc=0,
                events=[dict(name="known", thread=7, serial=3)])
    yield "outside-lock", check_lock, (lock, ["known"]), "OutsideLock"
    # A correct activation does not imply a correct product. Recompute the
    # widened result and readback hash too, so no incidental checksum catches it.
    data = panel([2., 1., -0., *[1 + i / 64 for i in range(62)]], [-1., 8., -0., *[2.] * 62])
    out = expected("mixed", SELECTOR, data, None)
    row = dict(name="mixed", route=route(SELECTOR), inputs=data, outputs=out, io=metadata(data, out))
    args = ("mixed", SELECTOR, data, out)
    for name, patch in (("strict-route", dict(executed=STRICT)), ("missing-candidate", dict(selected=None)),
                        ("silent-fallback", dict(fallback="cpu")), ("missing-status", dict(status=None))):
        yield name, check_row, (dict(row, route=dict(row["route"], **patch)), *args), "WrongRoute mixed"
    strict = host_output("ffn", data)
    bad = dict(out, silu16=[hbits(single(w)) for w in strict["silu32"]],
               product16=[hbits(single(w)) for w in strict["out32"]], out32=strict["out32"])
    yield "strict-result", check_row, (dict(row, outputs=bad, io=metadata(data, bad)), *args), "mixed.silu16 lane=0 "
    for name, column, index, value in (("activation", "silu16", 0, 0x345c), ("eight", "state", 1, 15),
                                       ("signed-zero", "up16", 2, 0), ("wrong-multiply", "product16", 0,
                                        s0.oracle(-1., 2., 0).product16), ("wrong-widen", "out32", 64, 0)):
        bad = deepcopy(out)
        bad[column][index] = value
        if column == "product16":
            bad["out32"][index] = fbits(half(value))
        yield name, check_row, (dict(row, outputs=bad, io=metadata(data, bad)), *args), f"mixed.{column} lane={index} "
    bad = deepcopy(out)
    for key in ("product16", "out32"):
        bad[key][31], bad[key][32] = bad[key][32], bad[key][31]
    yield "lane-order", check_row, (dict(row, outputs=bad, io=metadata(data, bad)), *args), "mixed.product16 lane=31 "
    yield "lost-tail", check_row, (dict(row, outputs=dict(out, out32=out["out32"][:-1])), *args), "LaneCount mixed.out32"
    yield "guard-overwrite", check_row, (dict(row, io=dict(row["io"], guard_sha256="0" * 64)), *args), "InvalidPublication"
    for key in ("silu16", "product16"):
        bad = out.copy()
        del bad[key]
        yield "missing-" + key, check_row, (dict(row, outputs=bad), *args), "IncompleteOutputs mixed"
    for name, data, failure in failures():
        if name not in ("unsupported", "cancel-after-64", "gate-inf", "up-nan", "product-overflow", "returned-nan"):
            continue
        for key, value in (("status", "OK"), ("commits", 1), ("published_bytes", 4), ("up_after_sha256", "0" * 64),
                           ("first_lane", 99), ("selected", STRICT)):
            bad = dict(name=name, inputs=data, outputs=dict(rejection(data, failure), **{key: value}))
            yield name + "-" + key, check_failure, (bad, name, data, failure), "InvalidFailure " + name
    data = matched()
    consumed = {arm: digest(host_output(arm, data)["out32"]) for arm in ARMS}
    runs = []
    for iteration in range(CASE["repeats"]):
        for arm in ARMS:
            t = len(runs) * 10
            runs.append(dict(route=route(arm), iteration=iteration, restore_begin=t, restore_end=t + 1, kernel_begin=t + 2,
                             kernel_end=t + 7, consumed_at=t + 8, taps=False, packed_w_copy_bytes=0,
                             gate_sha256=digest(data["gate32"]), up_before_sha256=digest(data["up32"]),
                             consumed_sha256=consumed[arm]))
    check_runs(runs, data, consumed)
    for arm in ARMS:
        i = len(ARMS) + ARMS.index(arm)
        bad = runs.copy()
        bad[i] = dict(runs[i], up_before_sha256=consumed[arm])
        yield "stale-up-" + arm, check_runs, (bad, data, consumed), "FreshUpRequired"
    for name, patch, reason in (("no-repeat", None, "MissingRepeat"),
                                ("weight-copy", dict(packed_w_copy_bytes=4), "HostWeightCopy"),
                                ("timed-taps", dict(taps=True), "TimedTaps"),
                                ("timed-restore", dict(kernel_begin=runs[-2]["restore_begin"]), "InvalidTimingBoundary"),
                                ("zero-duration", dict(kernel_end=runs[-2]["kernel_begin"]), "InvalidTimingBoundary"),
                                ("relabeled-strict", dict(consumed_sha256=consumed["ffn"]), "UnconsumedProduct"),
                                ("relabeled-conversion", dict(consumed_sha256=consumed[CONVERTED]), "UnconsumedProduct")):
        bad = runs[:-1] if patch is None else [*runs[:-2], dict(runs[-2], **patch), runs[-1]]
        yield name, check_runs, (bad, data, consumed), reason


class Learned8Controls(unittest.TestCase):
    def test_s0_diagnostics_and_tail_coverage(self):
        s0.check_files(FIXTURES, CASE["pins"])
        seen = set()
        for name, arm, data in panels():
            with self.subTest(panel=name):
                out = host_output(arm, data)
                row = dict(name=name, route=route(arm), inputs=data, outputs=out, io=metadata(data, out))
                check_row(row, name, arm, data, expected(name, arm, data, None))
                if name.startswith("matched-"):
                    seen.add(digest(out["out32"]))
                if name == "finite":
                    self.assertEqual(out["state"].count(-1), s0.SWEEP["saturated"])
                    self.assertEqual(set(out["state"]), set(range(-1, 16)))
        self.assertEqual(len(seen), len(ARMS))

    def test_rejection_precedence(self):
        for name, data, (status, operand, first, phase) in failures():
            if phase in ("selection", "checkpoint", "returned"):
                continue
            with self.subTest(case=name), self.assertRaisesRegex(ValueError, f"^{status} {operand} lane={first}$"):
                for i, (u, g) in enumerate(zip(data["up"], data["gate"], strict=True)):
                    s0.oracle(single(u), single(g), i)

    def test_independent_qfloat_words(self):
        rows = [[int(x, 16) for x in r[:7]] for r in s1.CASE["qfloat"]["cases"]]
        self.assertEqual(primitive_table(rows, True)[0x3c00, 0x3c00, 0xbc00], (0x400f, 0xf, 0x1400))
        self.assertEqual(primitive_table([[0x3c00, 0x3c00, 0x400f, 0x3c01]], False)[0x3c00, 0x3c00], (0x400f, 0x3c01))
        with self.assertRaisesRegex(ValueError, "QfloatConversion"):
            primitive_table([[0x3c00, 0x3c00, 0x400f, 0x3c00]], False)
        with self.assertRaisesRegex(ValueError, "MissingAffine"):
            qlane(1., 1., dict(affine={}, product={}))
        # Disposable ordered product transcript, not a claim about 8 * 1/8
        # on hardware. Replaying a Qfloat word must not yield host IEEE 1.
        ref = dict(product=primitive_table([[0x3000, 0x4800, 0x400f, 0x3c01]], False))
        lane = qlane(.125, 8., ref)
        self.assertEqual(lane[2:], (-1, -1, 0x4800, 0x3c01, 0x3f802000, -1, -1, 0x400f))
        with self.assertRaisesRegex(ValueError, "MissingProduct"):
            qlane(1., 8., ref)

    def test_negative_controls(self):
        for name, check, args, reason in faults():
            with self.subTest(fault=name), self.assertRaisesRegex(ValueError, "^" + re.escape(reason)):
                check(*args)


class DeviceKernel(unittest.TestCase):
    def test_forced_learned8(self):
        if DEVICE is None:
            # Build the real host parser, not a reconstruction of its Mode enum.
            # Deliberately omit the library path: recognized modes stop BEFORE
            # FastRPC. A missing compiler, SDK or board is not an intended RED.
            with tempfile.TemporaryDirectory() as work:
                exe = Path(work) / "hmx_session"
                zig = os.environ.get("ZIG", str(Path.home() / ".zig/latest/zig"))
                # The host includes AArch64 SDOT even though the parser never
                # reaches it. Compile the unchanged dynamic host object. Link
                # it with static musl ONLY for this emulator-side CLI check.
                target = ["-target", "aarch64-linux-musl", "-mcpu", "cortex_a78c"]
                obj = Path(work) / "host.o"
                subprocess.run([zig, "build-obj", *target, "-lc", "-dynamic", "-fllvm",
                                "--dep", "mapped_model", "--dep", "plan", "--dep", "ops",
                                "-Mroot=tools/ai/hmx_session.zig", *target, "-Mmapped_model=src/engine/hmx_mapping.zig",
                                *target, "-Mplan=src/engine/plan.zig", *target, "-Mops=src/engine/ops.zig",
                                f"-femit-bin={obj}"], cwd=s0.ROOT, check=True)
                subprocess.run([zig, "build-exe", obj, *target, "-static", "-lc", "-flld", f"-femit-bin={exe}"],
                               cwd=work, check=True)
                for arm in ("ffn", SELECTOR):
                    run = subprocess.run(["qemu-aarch64", exe, arm], env={"PATH": os.environ["PATH"]},
                                         cwd=work, capture_output=True, text=True, timeout=5)
                    self.assertNotEqual(run.returncode, 0)
                    if arm == SELECTOR and "error: Usage" in run.stderr:
                        self.fail(f"unsupported: hmx_session rejected forced {SELECTOR} (error: Usage); ffn reached error: MissingPath")
                    self.assertIn("error: MissingPath", run.stderr)
            self.fail(f"forced {SELECTOR} has no cDSP reply; selector recognition alone cannot satisfy S2")
        trace, pins, raw = DEVICE
        pins = wire.fields(wire.capture.load(pins), "build s1 reference_sha256")
        validate(wire.capture.load(trace), pins, reference(raw, pins))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", action="store_true")
    parser.add_argument("--fault")
    for key in ("capture", "pins", "reference"):
        parser.add_argument("--" + key, type=Path)
    args, unittests = parser.parse_known_args()
    if args.inputs:
        print(json.dumps(request(), allow_nan=False, separators=(",", ":")))
        sys.exit(0)
    if args.fault:
        for name, check, values, _ in faults():
            if name == args.fault:
                try:
                    check(*values)
                except ValueError as error:
                    raise SystemExit(f"S2 RED: {error}") from error
                raise AssertionError(f"Accepted false claim: {name}")
        parser.error("Unknown fault: " + args.fault)
    if args.capture or args.pins or args.reference:
        if not (args.capture and args.pins and args.reference):
            parser.error("--capture, --pins and --reference must be supplied together")
        DEVICE = args.capture, args.pins, args.reference
    unittest.main(argv=[sys.argv[0], *unittests])

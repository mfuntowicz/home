#!/usr/bin/env python3
"""K1.RED: python3 -B tools/ai/test_v75_k1_strict_baseline.py -v

Use --fault NAME instead of -v for one failing measurement claim. This is a
synthetic pilot-pair validator, not a capture, variant selector or board proof.
The current strict *control* is the NUM row-dispatched FP32 device kernel, not
bitwise expNeg4. Keep its exact repeat separate from the CPU error budgets.

v75.k1.strict.v1: frozen build and tensor pins are independent arguments. One
untimed diagnostic binds the operands, product, W2 pack and downstream output.
Each timed run contains load provenance, a method-17 EXECUTE RPC and final ffn
observation, never a hidden-tensor tap. The only exclusive claims allowed are
residuals of nested clocks. The JSON fixture compresses the wire bytes only;
the validator consumes actual 112/936-byte layouts. Neither the ABI nor these
tests authenticate the loaded image. GREEN needs external load proof, real
H5.2F.NUM sweeps and codegen evidence, not these synthetic IDs or durations.
"""

from functools import cache
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

if __package__:
    from . import h5_ffn_numeric as numeric, h5_session_runner as wire, test_h5_ffn_numeric as pilot
else:
    import h5_ffn_numeric as numeric, h5_session_runner as wire, test_h5_ffn_numeric as pilot


FIXTURE = Path(__file__).with_name("fixtures") / "v75/k1_strict_baseline.json"
cpu, device = pilot.cpu, pilot.device
require, expect = device.require, wire.mapping._expect
N, WIDTH, HIDDEN = device.TOKENS, device.WIDTH, device.HIDDEN
VARIANT = "h5.2f-num-fp32"
# Independent synthetic stand-ins for hashes of the approved host and DSP files.
BUILD = {name: hashlib.sha256(b"K1.RED synthetic " + binary).hexdigest()
         for name, binary in (("host", b"hmx_session"), ("skeleton", b"libhome_hmx_probe.so"))}


def execution(rpc):
    """The first layer-8 pilot in a fresh session. W3 must overwrite all of up."""
    wire.fields(rpc, "scalar sizes request reply worker_ns completed_ns rc", "UnexpectedRPC")
    expect(rpc, dict(scalar=wire.M17, sizes=[112, 936], rc=0), "WrongMethod")
    tx, rx = wire.hexbytes(rpc["request"], 112), wire.hexbytes(rpc["reply"], 936)
    version, op, epoch, session, mode, caps = struct.unpack_from("<IIQQII", tx)
    require((version, op, mode, caps) == (1, 3, 3, 3) and tx[:32] == rx[:32], "WrongMode")
    require(epoch and session == epoch + 1 and struct.unpack_from("<4I2Q", rx, 32) ==
            (0, 75, 112, 7, 100, epoch + 1), "WrongDispatch")
    ticket = wire.REQ.unpack_from(tx, 32)
    require(ticket[:-1] == (0x4608, session, epoch, 51, 1, epoch + 1, 100, 0, N, 88)
            and tx[32:88] == rx[64:120] and rpc["completed_ns"] < ticket[-1], "StaleTicket")
    pilot.capture.check_completion(pilot.capture.completion(rx), 0)
    offset, count, elapsed, macs = struct.unpack_from("<4Q", rx, 144)
    require((offset, count, macs) == (384 + device.IO_BYTES, device.IO_BYTES, 3 * WIDTH * HIDDEN * N),
            "IncompleteFFN")
    # Product fields [8:11] are producer, consumer and scratch offset. Matching
    # shapes, tags and even the right weight IDs cannot establish these edges.
    for pos, index, slots, reason in (
        (208, 17, (1, 2, device.IO_BYTES), "GateBinding"),
        (288, 18, (1, 3, device.IO_BYTES + 4 * N * HIDDEN), "FreshUpRequired"),
        (800, 57, (4, 5, 0), "MissingW2"),
    ):
        m, k = (WIDTH, HIDDEN) if pos == 800 else (HIDDEN, WIDTH)
        product = struct.unpack_from("<20I", rx, pos)
        require(product[:5] == (index, 7, 0x31494d48, 0, N * m) and product[8:11] == slots
                and product[7] == wire.mapping._w8(m, k)[2] and product[11:17] ==
                (4 * N * m, m, k, N, 0 if pos == 288 else N // 64, 1) and product[18:] == (0, 0), reason)
    return epoch, rx, elapsed


def timing(run, previous):
    rpc = run["rpc"]
    begin, end = (wire.uint(rpc[key]) for key in ("worker_ns", "completed_ns"))
    require(begin < end, "ZeroDuration RPC")
    epoch, rx, elapsed = execution(rpc)
    require(previous <= epoch <= begin, "ReplayedRun")
    require(0 < elapsed * 1000 <= end - begin, "DSPDuration")
    # hs_step_done stamps *after* each operation. hs_ffn runs between the
    # hmx_lock and execute stamps, NOT until drain, unlock or idle_us.
    idle = struct.unpack_from("<Q", rx, 792)[0]
    thread = struct.unpack_from("<I", rx, 780)[0]
    last = idle - elapsed
    require(thread and last >= 0, "InvalidClock")
    steps = {}
    for i, name in enumerate(wire.STEPS):
        tick, rc, tid = struct.unpack_from("<QiI", rx, 368 + 16 * i)
        require(last <= tick <= idle and rc == 0 and thread == tid, "ResourceTimeline")
        steps[name] = last = tick
    execute = steps["execute"] - steps["hmx_lock"]
    stages = {}
    for index, name in enumerate(device.STAGES, 1):
        code, us = struct.unpack_from("<II", rx, 880 + 8 * (index - 1))
        require(code == index, "StageOrder " + name)
        require(us > 0, "ZeroDuration " + name)
        stages[name] = us
    total = sum(stages.values())
    require(total <= execute, "StagesOutsideExecute")
    wire.same(run["exclusive"], dict(rpc_outside_dsp_ns=end - begin - elapsed * 1000,
              dsp_outside_execute_us=elapsed - execute, execute_outside_stages_us=execute - total),
              "InclusiveAsExclusive")
    return end, dict(rpc_ns=end - begin, dsp_elapsed_us=elapsed, execute_us=execute, stage_us=stages)


def validate_baseline(record, reference, build):
    wire.fields(record, "schema kind promoted requested model_sha256 host_clock dsp_clock diagnostic runs")
    expect(record, dict(schema="v75.k1.strict.v1", kind="synthetic", promoted=False, model_sha256=device.MODEL,
                        host_clock="CLOCK_MONOTONIC", dsp_clock="HAP_perf_get_time_us"), "EvidenceMismatch")
    expect(record, dict(requested=VARIANT), "WrongVariant")
    diag = wire.fields(record["diagnostic"], "timed layer stages input_sha256 gate_sha256 up_sha256 "
                       "product_sha256 w2_pack_sha256 down_sha256 output_sha256", "MissingDiagnostic")
    expect(diag, dict(timed=False, layer=8), "TimedCapture")
    for key, reason in (("input", "InputMismatch"), ("gate", "GateMismatch"), ("up", "UpMismatch"),
                        ("product", "SwiGLUMismatch"), ("w2_pack", "W2Packing"), ("down", "DownMismatch"),
                        ("output", "OutputMismatch")):
        key += "_sha256"
        require(diag[key] == wire.digest(reference[key]), reason)
    stages = wire.fields(diag["stages"], " ".join(device.STAGES), "StageCoverage")
    for name in device.STAGES:
        numeric._metrics(name, stages[name])
    runs = wire.mapping._array(record["runs"], "MissingRepeat")
    require(len(runs) == 2, "MissingRepeat")
    previous, timings = 0, []
    for run in runs:
        wire.fields(run, "loaded_host_sha256 loaded_skeleton_sha256 selected device fallback rpc ffn exclusive",
                    "UnexpectedRunFields")
        expect(run, dict(selected=VARIANT, device="cdsp", fallback=None), "WrongVariant")
        expect(run, dict(loaded_host_sha256=wire.digest(build["host"])), "StaleHost")
        expect(run, dict(loaded_skeleton_sha256=wire.digest(build["skeleton"])), "StaleDSP")
        previous, sample = timing(run, previous)
        timings.append(sample)
        result = wire.fields(run["ffn"], "layer input_sha256 cpu_sha256 output_sha256 " + " ".join(numeric._METRICS),
                             "MissingOutput")
        expect(result, dict(layer=8, input_sha256=diag["input_sha256"], cpu_sha256=reference["cpu_sha256"]),
               "InputMismatch")
        expect(result, dict(output_sha256=diag["output_sha256"]), "RepeatMismatch")
        require(numeric.validate_output(result) == numeric._metrics("residual_add", stages["residual_add"]),
                "DiagnosticMismatch")
    return dict(kind="synthetic", promoted=False, layer=8, tokens=N, activations_per_call=N * HIDDEN,
                compared_words_per_call=N * WIDTH, w2_group_widths=[min(WIDTH, HIDDEN - i) for i in range(0, HIDDEN, WIDTH)],
                isolated_activation_us=None, w2_pack_only_us=None,
                **{name: [sample[name] for sample in timings] for name in timings[0]})


# The remainder builds disposable controls. No device or production code runs.
@cache
def observations(fault=None):
    src = cpu.source(8)
    residual = [list(map(cpu.number, row)) for row in src["residual"]]
    ref, packs, _ = cpu.forward(src)
    observed = ref.copy()
    if fault == "swap":
        observed, packs, _ = cpu.forward(src, "swap")
    elif fault == "mutated-up":
        # A second in-place multiply without W3 restoration. Recompute the
        # pack, projection, post-norm and residual, not just a fault label.
        observed["z"] = [[cpu.f32(cpu.silu(x) * y) for x, y in zip(g, z)] for g, z in zip(ref["g"], ref["z"])]
        packs["down"] = cpu.pack(observed["z"])
        observed["d"], _ = cpu.project(packs["down"], src["weights"]["W2"])
        observed["post"] = cpu.normalize(observed["d"], src["norms"]["post_ffn_norm"])
        observed["out"] = cpu.add(residual, observed["post"])
    for key in ("post", "out"):
        observed[key] = [observed[key][0].copy(), *observed[key][1:]]
        observed[key][0][7] += 2 ** -18
    stages = {name: pilot.metrics(ref[key], observed[key], N) for name, key in pilot.TAPS.items()}
    packed = hashlib.sha256()
    for token in range(N):
        for group in packs["down"][token % len(residual)]:
            packed.update(struct.pack("<I", int(group["dx"], 16)))
            packed.update(bytes(group["codes"]))
    binding = dict(layer=8, input_sha256=cpu.digest(residual, N), output_sha256=cpu.digest(observed["out"], N))
    diag = dict(binding, timed=False, stages=stages, gate_sha256=cpu.digest(observed["g"], N),
                up_sha256=cpu.digest(observed["v"], N), product_sha256=cpu.digest(observed["z"], N),
                w2_pack_sha256=packed.hexdigest(), down_sha256=cpu.digest(observed["d"], N))
    result = dict(binding, cpu_sha256=cpu.digest(ref["out"], N), **stages["residual_add"])
    return json.dumps([diag, result], allow_nan=False)


def encode_pilot(data):
    epoch = data["epoch"]
    header = struct.pack("<IIQQII", 1, 3, epoch, epoch + 1, 3, 3)
    tx = header + struct.pack("<7Q2I2Q", 0x4608, epoch + 1, epoch, 51, 1, epoch + 1, 100, 0, 256, 88, epoch + 5000000000)
    rx = bytearray(936)
    rx[:32], rx[64:120] = header, tx[32:88]
    struct.pack_into("<4I2Q", rx, 32, 0, 75, 112, 7, 100, epoch + 1)
    struct.pack_into("<6I4Q", rx, 120, 0, 0xffffffff, 1, 256, 6, 1, 2097536, 2097152, data["elapsed_ticks"], 12079595520)
    # Independent literal geometry, layer 8 in the first 72 inventory entries.
    for pos, product in (
        (208, (17, 7, 0x31494d48, 0, 1966080, 1, 252641280, 15790080, 1, 2, 2097152, 7864320, 7680, 2048, 256, 4, 1)),
        (288, (18, 7, 0x31494d48, 0, 1966080, 2, 0, 15790080, 1, 3, 9961472, 7864320, 7680, 2048, 256, 0, 1)),
        (800, (57, 7, 0x31494d48, 0, 524288, 4, 94765056, 15794176, 4, 5, 0, 2097152, 2048, 7680, 256, 4, 1)),
    ):
        struct.pack_into("<17I", rx, pos, *product)
    for i, tick in enumerate(data["steps_us"]):
        struct.pack_into("<QiI", rx, 368 + 16 * i, tick, 0, 13)
    struct.pack_into("<12IiIIIQQ", rx, 720, 8388608, 8388608, 1, 0, 2387968, 1,
                     14, 7, 0, 14, 7, 0, 0, 100000, 8, 13, 0, data["idle_us"])
    for i, us in enumerate(data["stages_us"]):
        struct.pack_into("<II", rx, 880 + 8 * i, i + 1, us)
    return tx.hex(), rx.hex()


def fixture():
    spec = wire.capture.load(FIXTURE)
    record = spec["record"]
    record["diagnostic"] = json.loads(observations())[0]
    for run in record["runs"]:
        rpc = run["rpc"]
        rpc["request"], rpc["reply"] = encode_pilot(run.pop("wire"))
        run["ffn"] = json.loads(observations())[1]
    return record, spec["reference"], spec["expected"]


FAULTS = {
    "stale-dsp": "StaleDSP", "wrong-variant": "WrongVariant", "swapped-gate-up": "GateMismatch",
    "missing-w2": "MissingW2", "zero-duration": "ZeroDuration swiglu", "mutated-up": "RepeatMismatch",
    "inclusive-as-exclusive": "InclusiveAsExclusive", "stale-up-slot": "FreshUpRequired",
    "cpu-as-dsp": "WrongVariant", "missing-w2-stage": "StageOrder W2", "zero-rpc": "ZeroDuration RPC",
    "zero-dsp": "DSPDuration", "outside-execute": "StagesOutsideExecute", "replayed": "ReplayedRun",
}


def corrupt(record, fault):
    first, repeat = record["runs"]
    rpc = repeat["rpc"]
    if fault == "stale-dsp":
        repeat["loaded_skeleton_sha256"] = hashlib.sha256(b"old skeleton").hexdigest()
    elif fault == "wrong-variant":
        repeat["selected"] = "learned8"
    elif fault == "cpu-as-dsp":
        repeat["device"] = "cpu"
    elif fault == "swapped-gate-up":
        record["diagnostic"] = json.loads(observations("swap"))[0]
    elif fault == "mutated-up":
        repeat["ffn"] = json.loads(observations("mutated-up"))[1]
    elif fault == "inclusive-as-exclusive":
        repeat["exclusive"]["execute_outside_stages_us"] = 22200
    elif fault == "zero-rpc":
        rpc["completed_ns"] = rpc["worker_ns"]
    elif fault == "replayed":
        repeat["rpc"] = first["rpc"]
    else:
        # Mutate the wire reply while keeping success, other stages and the
        # final prediction intact. The sum alone still fits the DSP clock.
        faults = {"stale-up-slot": (288 + 40, 2097152), "missing-w2": (800, 0),
                  "missing-w2-stage": (912, 6), "zero-duration": (908, 0),
                  "zero-dsp": (160, 0), "outside-execute": (908, 3500)}
        pos, value = faults[fault]
        rx = bytearray.fromhex(rpc["reply"])
        struct.pack_into("<I", rx, pos, value)
        rpc["reply"] = rx.hex()


class StrictBaselineTests(unittest.TestCase):
    def test_strict_pilot_pair(self):
        record, reference, expected = fixture()
        self.assertEqual(validate_baseline(record, reference, BUILD), expected)

    def test_false_claims(self):
        for fault, reason in FAULTS.items():
            with self.subTest(fault=fault):
                record, reference, _ = fixture()
                corrupt(record, fault)
                with self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                    validate_baseline(record, reference, BUILD)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--fault":
        name = sys.argv[2]
        if name not in FAULTS:
            raise SystemExit("Expected one of: " + ", ".join(FAULTS))
        damaged, pins, _ = fixture()
        corrupt(damaged, name)
        try:
            validate_baseline(damaged, pins, BUILD)
        except ValueError as error:
            raise SystemExit(f"K1 RED: {error}") from error
        raise AssertionError(f"Accepted false baseline: {name}")
    unittest.main()

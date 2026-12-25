#!/usr/bin/env python3
"""Additional H5.2F.NUM gate on two independent method-17 ffn traces.

    python3 -B tools/ai/test_h5_ffn_numeric_device.py --trace run.jsonl \
        --repeat rerun.jsonl --diagnostic untimed.jsonl

Use the existing test_h5_ffn_device capture, not a simulator. Each ffn event
adds finite, max_abs_error, relative_l2, cosine and first_divergence to the
existing final observation. The separate diagnostic JSONL contains one object
per turn: layer, input_sha256, output_sha256, timed:false and stages mapping
all seven names to those metrics plus compared_words. No debug tensors in the
timed RPC. This checks numerical evidence, not artifact provenance or timing.
"""

import argparse
import json
from pathlib import Path
import struct

if __package__:
    from . import test_h5_ffn_device as device
else:
    import test_h5_ffn_device as device


require = device.require
METRICS = ("compared_words", "finite", "max_abs_error", "relative_l2", "cosine", "first_divergence")
MISSING = "unsupported: tools/ai/h5_ffn_numeric.py missing"


def validator():
    if not Path(__file__).with_name("h5_ffn_numeric.py").is_file():
        raise ValueError(MISSING)
    if __package__:
        from . import h5_ffn_numeric
    else:
        import h5_ffn_numeric
    return h5_ffn_numeric


def completion(reply):
    # hs_completion starts at 64; hs_resources at 368, with issued at +376.
    status, op, routes, end, mapping, finite = struct.unpack_from("<6I", reply, 120)
    issued = list(struct.unpack_from("<3I", reply, 744))
    completed = list(struct.unpack_from("<3I", reply, 756))
    callback, bound, points, _, requested = struct.unpack_from("<iIIIQ", reply, 768)
    released, rc = struct.unpack_from("<Qi", reply, 368 + 17 * 16)
    require(callback == rc == 0 and bound == 100000, "ReleaseContract")
    return dict(status=status, failed_op=op, routes=routes, end_position=end, mapping=mapping, finite=finite,
                output_bytes=struct.unpack_from("<Q", reply, 152)[0], issued=issued, completed=completed,
                safe_points=points, release_us=released - requested if requested else None)


def check_completion(row, turn, *, revoked_before=None, in_swiglu=False):
    # The 936-byte completion can distinguish pre-stage from in-flight
    # revocation by the logical access ledger, not the exact SwiGLU row.
    stop = len(device.STAGES) if revoked_before is None else revoked_before
    require(row["completed"] == row["issued"], "DrainRequired")
    require(row["safe_points"] == stop + 1, "CheckpointCoverage")
    if revoked_before is None:
        require(row["status"] == 0 and row["failed_op"] == 0xffffffff, "FirstFailure")
        require((row["routes"], row["end_position"], row["mapping"], row["finite"], row["output_bytes"]) ==
                (1, (turn + 1) * device.TOKENS, 6, 1, device.IO_BYTES), "InvalidPublication")
        issued = stop
    else:
        require(row["status"] == 8 and row["failed_op"] == stop, "FirstFailure")
        require(not any(row[k] for k in ("routes", "end_position", "mapping", "finite", "output_bytes")),
                "InvalidPublication")
        require(row["release_us"] is not None, "ReleaseDeadline")
        issued = stop if in_swiglu else stop - 1
    require(row["issued"] == [2 * issued, issued, 0], "CheckpointCoverage")
    require(row["release_us"] is None or 0 <= row["release_us"] <= 100000, "ReleaseDeadline")


def predictions(events):
    require(events and [e["index"] for e in events] == list(range(len(events))) and
            events[0]["event"] == "start" and events[0]["data"]["schema"] == "h5.2f.raw.v1" and
            events[-1]["event"] == "end" and events[-1]["data"]["events"] == len(events), "IncompleteTrace")

    def records(name):
        return [e["data"] for e in events if e["event"] == name]

    model, = records("model")
    require(model["sha256"] == device.MODEL and model["tokens"] == device.TOKENS, "ModelMismatch")
    turns = records("ffn")
    require([p["layer"] for p in turns] == device.LAYERS, "WeightCoverage")
    for result in turns:
        require(all(field in result for field in METRICS), "MissingMetric residual_add")
    calls = records("rpc")
    ops = [1, 2] + [3, 4] * len(turns) + [6]
    require(len(calls) == len(ops), "SubmissionMismatch")
    for i, (call, op) in enumerate(zip(calls, ops)):
        tx = bytes.fromhex(call["request"])
        require(call["scalar"] == 0x11010100 and call["rc"] == 0 and struct.unpack_from("<II", tx) == (1, op),
                "SubmissionMismatch")
        if op == 3:
            turn = (i - 2) // 2
            rx = bytes.fromhex(call["reply"])
            require(call["sizes"] == [len(tx), len(rx)] == [112, 936] and tx[:32] == rx[:32] and
                    struct.unpack_from("<IIQ", tx, 24) == (3, 3, 0x4600 + turns[turn]["layer"]) and
                    tx[32:88] == rx[64:120] and struct.unpack_from("<II", tx, 88) == (turn * device.TOKENS, device.TOKENS),
                    "ExecutionBinding")
            check_completion(completion(rx), turn)
    closed, = records("close")
    require(closed["rc"] == closed["live_slots"] == 0, "UncleanClose")
    return model["epoch"], turns


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("trace", "repeat", "diagnostic"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()

    def read_rows(path):
        with path.open(encoding="utf-8") as source:
            return [json.loads(line) for line in source]

    epoch, primary = predictions(read_rows(args.trace))
    other_epoch, repeat = predictions(read_rows(args.repeat))
    require(epoch != other_epoch, "ReplayedTrace")
    record = dict(schema="h5.2f.numeric.v1", kind="device", model_sha256=device.MODEL, tokens=device.TOKENS,
                  primary=primary, repeat=repeat, diagnostic=read_rows(args.diagnostic))
    print(json.dumps(validator().validate_evidence(record), indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, struct.error) as error:
        raise SystemExit(f"H5.2F.NUM device test failed: {error}") from error

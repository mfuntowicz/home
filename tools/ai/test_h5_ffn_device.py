#!/usr/bin/env python3
"""Run the real H5.2F probe over SSH. No offline or fallback execution.

    tools/ai/build_h5_session_probes.sh /tmp/h5-ffn-build
    python3 -B tools/ai/test_h5_ffn_device.py --build /tmp/h5-ffn-build --ssh ventuno

The host checks every output word against a separate signed-dot CPU oracle.
Here we also inspect the recorded FastRPC controls, not just a success flag.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import statistics
import struct
import subprocess
import sys

if __package__:
    from .h5_ffn_numeric import validate_output
else:
    from h5_ffn_numeric import validate_output


MODEL = "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4"
LAYERS = [8, *range(24)]
STAGES = ("ffn_norm", "W1", "W3", "swiglu", "W2", "post_ffn_norm", "residual_add")
TOKENS, WIDTH, HIDDEN = 256, 2048, 7680
IO_BYTES = TOKENS * WIDTH * 4


def require(ok, message):
    if not ok:
        raise ValueError(message)


def capture(args):
    files = [args.build / name for name in ("hmx_session", "libhome_hmx_probe.so")]
    build = (args.build / "h5-session-build.txt").read_text()
    require(build.startswith("0.17.1\n") and "443d69222de81c39c48b8167acb5fafb6f9affdd" in build,
            "expected the pinned session toolchain")
    sums = [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}" for path in files]
    require(all(line in build.splitlines() for line in sums), "stale session binary or skeleton")
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_@.-]*", args.ssh), "invalid SSH host")
    options = ["-oBatchMode=yes", "-oConnectTimeout=10"]

    def remote(cmd, **kwargs):
        return subprocess.run(["ssh", *options, args.ssh, cmd], capture_output=True, timeout=180, **kwargs)

    tmp = remote("set -e; test \"$(uname -m)\" = aarch64; test -r /dev/fastrpc-cdsp; mktemp -d /tmp/h5-ffn.XXXXXXXX",
                 check=True).stdout.decode().strip()
    require(re.fullmatch(r"/tmp/h5-ffn\.[a-zA-Z0-9]{8}", tmp), "unexpected device directory")
    try:
        subprocess.run(["scp", *options, *files, f"{args.ssh}:{tmp}/"], check=True, timeout=60)
        cmd = (f"set -e; cd {tmp}; sha256sum --status -c -; "
               f"exec env -u HOME_LFM3_MMPROJ -u HOME_LFM3_TOKENIZER DSP_LIBRARY_PATH={tmp} "
               f"HOME_LFM3_BACKBONE={shlex.quote(args.model)} taskset -c 0-3 ./hmx_session ")

        def run(mode, trace=None):
            result = remote(cmd + mode, input=("\n".join(sums) + "\n").encode())
            if trace:
                with trace.open("xb") as out:
                    out.write(result.stdout)
            if result.returncode:
                sys.stderr.buffer.write(result.stderr)
                raise ValueError(f"H5.2F {mode} failed on {args.ssh} (exit {result.returncode})")
            require(b"cdsp UNSIGNED_PD_SUPPORT id=1 rc=0 value=1" in result.stderr.splitlines(),
                    "unsigned cDSP support not confirmed")
            return [json.loads(line) for line in result.stdout.splitlines()]

        events = run("ffn", args.trace)
        if args.diagnostic:
            # A different process and session mode, not debug traffic in the timed trace.
            raw = run("ffn_diagnostic")
            require(raw[0]["data"]["mode"] == "ffn_diagnostic" and raw[-1]["event"] == "end" and
                    raw[-1]["data"]["events"] == len(raw), "incomplete diagnostic pass")
            stages = [e["data"] for e in raw if e["event"] == "ffn_diagnostic"]
            require([row["layer"] for row in stages] == LAYERS, "incomplete diagnostic sweep")
            with args.diagnostic.open("x", encoding="utf-8") as out:
                for row in stages:
                    print(json.dumps(row, allow_nan=False, separators=(",", ":")), file=out)
        return events
    finally:
        remote(f"cd {tmp} && rm -f hmx_session libhome_hmx_probe.so && rmdir {tmp}", check=True)


def check(events):
    require(events and [e["index"] for e in events] == list(range(len(events))), "missing device trace events")
    require(events[0]["event"] == "start" and events[0]["data"]["schema"] == "h5.2f.raw.v1" and
            events[-1]["event"] == "end" and events[-1]["data"]["events"] == len(events), "missing H5.2F trace")

    def records(name):
        return [e["data"] for e in events if e["event"] == name]

    require(events[0]["data"]["mode"] == "ffn" and not records("ffn_diagnostic"), "timed debug capture")
    model, = records("model")
    require(model["sha256"] == MODEL and model["bytes"] == 1846240768 and model["tokens"] == TOKENS, "wrong model")
    packs = records("pack")
    require([w["name_id"] for w in packs] == list(range(1, 73)), "missing or repacked FFN weight")
    require(records("private") == [{"index": 5, "bytes": IO_BYTES + 2 * TOKENS * HIDDEN * 4, "prot": 0}],
            "DSP intermediate arena not protected")
    # DMA_BUF_SYNC applies to the whole FD. Only the public I/O FD may
    # cross ownership after registration, never the W or scratch banks.
    syncs = [(s["index"], s["flags"], s["rc"]) for s in records("sync")]
    cold = [(i, f, 0) for i in range(5) for f in (3, 7)]
    warm = [(6, f, 0) for f in (3, 7, 1, 5)] * len(LAYERS)
    require(syncs == cold + warm, "unexpected host handoff or cache failure")
    predictions = records("ffn")
    require([p["layer"] for p in predictions] == LAYERS, "expected layer 8 then all 24 weight sets")
    require(len({p["input_sha256"] for p in predictions}) == 1, "residual changed across weight sets")
    calls = records("rpc")
    expected = [1, 2] + [3, 4] * len(LAYERS) + [6]  # negotiate, register, (execute, ACK)*, close
    require(len(calls) == len(expected), "unexpected FastRPC submission count")
    register = [e["index"] for e in events if e["event"] == "rpc"][1]
    require(all(e["index"] < register for e in events if e["event"] in ("pack", "private")),
            "unprotected scratch or warm repack")
    elapsed, dsp, stages = [], [], []
    for i, (rpc, op) in enumerate(zip(calls, expected)):
        tx, rx = bytes.fromhex(rpc["request"]), bytes.fromhex(rpc["reply"])
        sizes = [1000 if op == 2 else 112, {1: 128, 2: 104, 3: 936}.get(op, 64)]
        require(rpc["scalar"] == 0x11010100 and rpc["rc"] == 0 and rpc["sizes"] == sizes == [len(tx), len(rx)],
                "non-session RPC, tensor argument or failed call")
        require(struct.unpack_from("<II", tx) == (1, op) and struct.unpack_from("<II", tx, 24) == (3, 3) and
                tx[:32] == rx[:32] and struct.unpack_from("<III", rx, 32) == (0, 75, len(tx)), "wrong mode or dispatch")
        if op == 4:
            require(tx[8:] == bytes.fromhex(calls[i - 1]["request"])[8:], "wrong ACK ticket")
        if op != 3:
            continue
        turn = len(elapsed)
        layer, result = LAYERS[turn], predictions[turn]
        require(struct.unpack_from("<Q", tx, 32)[0] == 0x4600 + layer and tx[32:88] == rx[64:120] and
                struct.unpack_from("<II", tx, 88) == (turn * TOKENS, TOKENS), "wrong layer or stale execution")
        require(struct.unpack_from("<6I", rx, 120) == (0, 0xffffffff, 1, (turn + 1) * TOKENS, 6, 1), "failed FFN")
        offset, count, us, macs = struct.unpack_from("<4Q", rx, 144)
        require((offset, count, macs) == (384 + IO_BYTES, IO_BYTES, 3 * WIDTH * HIDDEN * TOKENS), "partial execution")
        for start, weight, name, x_packs in zip((208, 288, 800), (2 * layer, 2 * layer + 1, 48 + layer),
                                                ("gate", "up", "down"), (4, 0, 4)):
            w = packs[weight]
            m, k = (WIDTH, HIDDEN) if name == "down" else (HIDDEN, WIDTH)
            product = struct.unpack_from("<20I", rx, start)
            require(w["tensor"] == f"blk.{layer}.ffn_{name}.weight" and
                    product[:8] == (weight + 1, 7, 0x31494d48, 0, TOKENS * m, w["mapping"] + 1, w["offset"], w["extent"]) and
                    product[11:] == (4 * TOKENS * m, m, k, TOKENS, x_packs, 1, w["samples"], 0, 0), "wrong HMX product")
        steps = list(struct.iter_unpack("<II", rx[880:]))
        require([code for code, _ in steps] == list(range(1, 8)) and 0 < sum(t for _, t in steps) <= us,
                "incomplete or misordered DSP stages")
        validate_output(result)
        rpc_us = (rpc["completed_ns"] - rpc["worker_ns"]) / 1000
        require(us <= rpc_us, "DSP work exceeds synchronous RPC window")
        elapsed.append(rpc_us)
        dsp.append(us)
        stages.append([t for _, t in steps])
    require(predictions[0]["output_sha256"] == predictions[9]["output_sha256"] and
            len({p["output_sha256"] for p in predictions}) == 24, "stale layer output or pilot mismatch")
    require(len(records("close")) == 1 and records("close")[0]["rc"] == records("close")[0]["live_slots"] == 0,
            "unclean close")
    return dict(pilot_layer=8, weight_sets=24, tokens=TOKENS, execution_rpcs=len(elapsed), ack_rpcs=len(elapsed),
                compared_words=sum(p["compared_words"] for p in predictions), tensor_rpc_bytes=0,
                host_intermediate_bytes=0, warm_packed_weight_copy_bytes=0, mapped_input_output_bytes_per_ffn=2 * IO_BYTES,
                driver_dma_bytes=None, pilot_rpc_us=elapsed[0], sweep_median_rpc_us=statistics.median(elapsed[1:]),
                sweep_median_dsp_us=statistics.median(dsp[1:]),
                sweep_median_stage_us=dict(zip(STAGES, map(statistics.median, zip(*stages[1:])))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True, help="fresh build_h5_session_probes.sh output")
    parser.add_argument("--ssh", default="ventuno")
    parser.add_argument("--model", default="/tmp/lfm3-q8/LFM3-Omni-2B-Q8_0.gguf", help="device path")
    parser.add_argument("--trace", type=Path, help="save raw device JSONL to a new file, including on failure")
    parser.add_argument("--diagnostic", type=Path, help="also save a separate untimed seven-stage JSONL pass")
    print(json.dumps(check(capture(parser.parse_args())), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        raise SystemExit(f"H5.2F device test failed: {error}") from error

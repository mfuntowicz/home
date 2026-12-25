#!/usr/bin/env python3
"""Capture two pristine method-17 sweeps and independent untimed K1 witnesses.

    tools/ai/build_h5_session_probes.sh /tmp/k1/build
    tools/ai/build_v75_k1_diagnostic.sh /tmp/k1/observer
    python3 -B tools/ai/v75_k1_capture.py --build /tmp/k1/build --observer /tmp/k1/observer --out /tmp/k1/run
    python3 -B tools/ai/v75_k1_capture.py --verify /tmp/k1/run

Only the ordinary build supplies timed calls. The mode-4-only observer reads
actual W2 VTCM bytes, checks all scales/codes against z, and exports digests.
The frozen RED validator accepts only kind=synthetic. Its explicitly separate
projection tests the contract, not image provenance or device execution.
"""

import argparse
import json
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys

if __package__:
    from . import test_v75_k1_strict_baseline as k1
else:
    import test_v75_k1_strict_baseline as k1


device, wire, require = k1.device, k1.wire, k1.require
BINS = dict(host="hmx_session", skeleton="libhome_hmx_probe.so")
FFN = "9759f960f947d8cc008c71e141797b5b4d462086cd95b5ff60c3736806e1a386"
TAPS = ("gate_sha256", "up_sha256", "product_sha256", "w2_pack_sha256", "down_sha256")
TIMED = ("primary", "repeat")
PASSES = ("reference", *TIMED, "stock-diagnostic", "diagnostic")


def save(path, value):
    with path.open("x", encoding="utf-8") as out:
        print(json.dumps(value, indent=2, allow_nan=False), file=out)


def pins(manifest):
    lines = manifest.read_text().splitlines()
    require(lines[0] == "0.17.1" and wire.TOOLCHAIN in lines[1] and wire.TARGET in lines, "WrongCompiler")
    require(FFN + "  dsp/hexagon/hmx/hmx_ffn_impl.h" in lines, "WrongFFN")
    result = {}
    for key, name in BINS.items():
        line, = [line for line in lines if line.endswith("  " + name)]
        result[key] = wire.digest(line.split()[0])
    return result


def capture(args):
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_@.-]*", args.ssh), "InvalidSSHHost")
    dest = args.out
    dest.mkdir()
    options = ["-oBatchMode=yes", "-oConnectTimeout=10"]
    commands = []

    def remote(command, **kwargs):
        argv = ["ssh", *options, args.ssh, command]
        commands.append(shlex.join(argv))
        return subprocess.run(argv, capture_output=True, timeout=180, **kwargs)

    paths = {"stock": args.build, "observer": args.observer}
    for kind, directory in paths.items():
        manifest = dest / (kind + ".txt")
        manifest.write_bytes((directory / "h5-session-build.txt").read_bytes())
        expected = pins(manifest)
        for key, name in BINS.items():
            require(wire.capture.digest(directory / name) == expected[key], "StaleBuild " + name)
    stock, observer = (pins(dest / (kind + ".txt")) for kind in paths)
    require(all(stock[key] != observer[key] for key in BINS), "DiagnosticNotSeparate")
    tmp = remote('set -e; test "$(uname -m)" = aarch64; test -r /dev/fastrpc-cdsp; '
                 'mktemp -d /tmp/v75-k1.XXXXXXXX', check=True).stdout.decode().strip()
    require(re.fullmatch(r"/tmp/v75-k1\.[a-zA-Z0-9]{8}", tmp), "InvalidDeviceDirectory")
    try:
        board = remote(f"set -eu; hostname; uname -a; cat /proc/sys/kernel/random/boot_id; "
                       f"cat /sys/devices/soc0/machine /sys/devices/soc0/revision; "
                       f"cat /sys/class/remoteproc/remoteproc2/state /sys/class/remoteproc/remoteproc2/firmware; "
                       f"dpkg-query -W linux-firmware-dragonwing qcom-fastrpc1; strace -V; "
                       f"sha256sum /lib/firmware/updates/qcom/qcs8300/cdsp0.mbn /lib/aarch64-linux-gnu/libcdsprpc.so.1 "
                       f"{shlex.quote(args.model)}; mkdir {tmp}/stock {tmp}/observer", check=True)
        (dest / "board.txt").write_bytes(board.stdout)
        require(device.MODEL.encode() in board.stdout, "WrongModel")
        for kind, directory in paths.items():
            files = [str(directory / name) for name in BINS.values()]
            argv = ["scp", *options, *files, f"{args.ssh}:{tmp}/{kind}/"]
            commands.append(shlex.join(argv))
            subprocess.run(argv, check=True, timeout=60)
        for name in PASSES:
            kind = "stock" if name in (*TIMED, "stock-diagnostic") else "observer"
            mode = "ffn" if name in TIMED else "ffn_diagnostic"
            path = f"{tmp}/{kind}"
            # Restrict syscall tracing to the executable and the loaded .so;
            # do not trap FastRPC ioctls, futexes, clock reads or output writes.
            cmd = (f"set -eu; cd {path}; chmod 500 hmx_session; chmod 400 libhome_hmx_probe.so; "
                   f"sha256sum hmx_session libhome_hmx_probe.so >&2; sha256sum --status -c -; "
                   f"env -u HOME_LFM3_MMPROJ -u HOME_LFM3_TOKENIZER -u ADSP_LIBRARY_PATH -u LD_PRELOAD "
                   f"DSP_LIBRARY_PATH={path} HOME_LFM3_BACKBONE={shlex.quote(args.model)} "
                   f"taskset -c 0-3 strace -qq -f -y -s 0 --seccomp-bpf -o {tmp}/load "
                   f"-e trace=execve,openat,read,pread64,mmap,close -P {path}/hmx_session "
                   f"-P {path}/libhome_hmx_probe.so {path}/hmx_session {mode}; "
                   f"cat {tmp}/load >&2; sha256sum hmx_session libhome_hmx_probe.so >&2")
            expected = pins(dest / (kind + ".txt"))
            checksums = "".join(f"{expected[key]}  {file}\n" for key, file in BINS.items())
            result = remote(cmd, input=checksums.encode())
            (dest / (name + ".jsonl")).write_bytes(result.stdout)
            (dest / (name + ".load")).write_bytes(result.stderr)
            require(result.returncode == 0, f"{name} exited {result.returncode}; see {name}.load")
            check_load(dest, name, kind)
    finally:
        clean = remote(f"cd {tmp} && rm -f load stock/hmx_session stock/libhome_hmx_probe.so "
                       f"observer/hmx_session observer/libhome_hmx_probe.so && rmdir stock observer {tmp}")
        save(dest / "commands.json", commands)
        clean.check_returncode()


def check_load(dest, name, kind):
    log = (dest / (name + ".load")).read_text()
    require("cdsp UNSIGNED_PD_SUPPORT id=1 rc=0 value=1" in log.splitlines(), "UnsignedDenied")
    host = re.search(r'^(\d+) execve\("(/tmp/v75-k1\.[a-zA-Z0-9]{8}/' + kind + r')/hmx_session",.* = 0$', log, re.M)
    require(host, "MissingHostExec " + name)
    skeleton = re.escape(host[2] + "/libhome_hmx_probe.so")
    require(re.search(r'openat\(.*"' + skeleton + r'",.* = \d+<' + skeleton + r'>', log) and
            re.search(r'(?:read|pread64)\(\d+<' + skeleton + r'>,.* = [1-9]\d*$', log, re.M),
            "MissingSkeletonRead " + name)
    loaded = {}
    for key, filename in BINS.items():
        before, after = re.findall(r"^([a-f0-9]{64})  " + re.escape(filename) + "$", log, re.M)
        require(before == after, "ImageChanged " + name)
        loaded[key] = before
    wire.same(loaded, pins(dest / (kind + ".txt")), "BuildMismatch " + name)
    return loaded, int(host[1])


def rows(events, event):
    return [e["data"] for e in events if e["event"] == event]


def pilot(events, loaded):
    # First EXECUTE, never a search for the first successful result.
    raw = rows(events, "rpc")[2]
    rpc = {k: raw[k] for k in ("scalar", "sizes", "request", "reply", "worker_ns", "completed_ns", "rc")}
    _, rx, elapsed = k1.execution(rpc)
    ticks = {name: struct.unpack_from("<Q", rx, 368 + 16 * i)[0] for i, name in enumerate(wire.STEPS)}
    execute = ticks["execute"] - ticks["hmx_lock"]
    stages = sum(duration for _, duration in struct.iter_unpack("<II", rx[880:]))
    exclusive = dict(rpc_outside_dsp_ns=rpc["completed_ns"] - rpc["worker_ns"] - 1000 * elapsed,
                     dsp_outside_execute_us=elapsed - execute, execute_outside_stages_us=execute - stages)
    return dict(loaded_host_sha256=loaded["host"], loaded_skeleton_sha256=loaded["skeleton"],
                selected=k1.VARIANT, device="cdsp", fallback=None, rpc=rpc, ffn=rows(events, "ffn")[0], exclusive=exclusive)


def report(run):
    rpc = run["rpc"]
    rx = bytes.fromhex(rpc["reply"])
    vtcm = wire.unpack("6I", "requested_bytes granted_bytes grant_id bias_skip reservation_bytes context", rx, 720)
    require(vtcm["reservation_bytes"] == vtcm["bias_skip"] + 413696 + 493568 * (device.TOKENS // 64)
            and vtcm["reservation_bytes"] <= vtcm["granted_bytes"] <= vtcm["requested_bytes"], "VTCMBounds")
    ticket = wire.unpack("7Q2I2Q", wire.REQUEST, bytes.fromhex(rpc["request"]), 32)
    return dict(ticket=ticket, vtcm=vtcm, exclusive=run["exclusive"], **k1.timing(run, 0)[1])


def evidence(dest):
    traces, loads, sweeps = {}, {}, {}
    last = 0
    for name in PASSES:
        timed = name in TIMED
        stock = timed or name == "stock-diagnostic"
        loads[name], pid = check_load(dest, name, "stock" if stock else "observer")
        events = traces[name] = list(wire.capture.rows(dest / (name + ".jsonl")))
        require([e["index"] for e in events] == list(range(len(events))) and events[0]["event"] == "start" and
                events[0]["data"]["owner"] == pid and events[0]["data"]["domain"] == 3 and
                events[0]["data"]["mode"] == ("ffn" if timed else "ffn_diagnostic") and
                events[-1]["event"] == "end" and events[-1]["data"]["events"] == len(events), "IncompleteTrace " + name)
        model, = rows(events, "model")
        require(model["sha256"] == device.MODEL and last < model["epoch"] < events[-1]["data"]["at_ns"], "ReplayedTrace")
        opened, = rows(events, "open")
        wire.same(opened, dict(epoch=model["epoch"], session_id=model["epoch"] + 1, mode=3 if timed else 4, rc=0),
                  "SessionBinding " + name)
        calls = rows(events, "rpc")
        ops = [1, 2] + [3, 4] * len(device.LAYERS) + [6]
        for op, rpc in zip(ops, calls, strict=True):
            tx, rx = bytes.fromhex(rpc["request"]), bytes.fromhex(rpc["reply"])
            require(rpc["scalar"] == wire.M17 and rpc["rc"] == 0 and tx[:32] == rx[:32] and
                    tx[:32] == struct.pack("<IIQQII", 1, op, opened["epoch"], opened["session_id"], opened["mode"], 3)
                    and rpc["sizes"] == [len(tx), len(rx)], "RouteMismatch " + name)
            if not timed and op == 3:
                copies = 6 if stock else 7
                require(len(rx) == 936 and struct.unpack_from("<6I", rx, 744) == (14 + copies, 7 + copies, 0) * 2,
                        "DiagnosticLedger " + name)
        last = events[-1]["data"]["at_ns"]
        require(not stock or not rows(events, "k1_taps"), "UnexpectedTaps")
        if timed:
            sweeps[name] = device.check(events)
            k1.pilot.capture.predictions(events)
        else:
            require([r["layer"] for r in rows(events, "ffn_diagnostic")] == device.LAYERS, "MissingDiagnostic")
            require([r["layer"] for r in rows(events, "ffn")] == device.LAYERS, "MissingOutput")
            close, = rows(events, "close")
            require(close["rc"] == close["live_slots"] == 0, "UncleanClose")
            if not stock:
                taps = rows(events, "k1_taps")
                require([r["layer"] for r in taps] == device.LAYERS and all(r["timed"] is False for r in taps), "TapCoverage")
                wire.same(taps[0], taps[9], "TapRotationMismatch")
    for name in ("stock-diagnostic", "diagnostic"):
        for event in ("ffn", "ffn_diagnostic"):
            wire.same(rows(traces[name], event), rows(traces["reference"], event), "DiagnosticMismatch " + name)
    wire.same(rows(traces["reference"], "k1_taps"), rows(traces["diagnostic"], "k1_taps"), "TapMismatch")
    diagnostics = rows(traces["diagnostic"], "ffn_diagnostic")
    numeric = k1.numeric.validate_evidence(dict(schema="h5.2f.numeric.v1", kind="device", model_sha256=device.MODEL,
              tokens=device.TOKENS, primary=rows(traces["primary"], "ffn"), repeat=rows(traces["repeat"], "ffn"),
              diagnostic=diagnostics))
    reference = rows(traces["reference"], "ffn")[0] | rows(traces["reference"], "k1_taps")[0]
    reference = {key: reference[key] for key in (*TAPS, "input_sha256", "output_sha256", "cpu_sha256")}
    taps = rows(traces["diagnostic"], "k1_taps")[0]
    diagnostic = diagnostics[0] | {key: taps[key] for key in TAPS}
    runs = [pilot(traces[name], loads[name]) for name in TIMED]
    record = dict(schema="v75.k1.strict.v1", kind="device", promoted=False, requested=k1.VARIANT,
                  model_sha256=device.MODEL, host_clock="CLOCK_MONOTONIC", dsp_clock="HAP_perf_get_time_us",
                  diagnostic=diagnostic, runs=runs)
    build = pins(dest / "stock.txt")
    projection = dict(record, kind="synthetic")
    checked = k1.validate_baseline(projection, reference, build)
    result = dict(numeric=numeric, sweeps=sweeps, central_rows=taps["central_rows"],
                  general_rows=device.TOKENS - taps["central_rows"], pilots=[report(run) for run in runs])
    return {"device.json": record, "device-report.json": result, "reference.json": reference, "build.json": build,
            "synthetic-validator-input.json": projection, "synthetic-validator-result.json": checked}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--observer", type=Path)
    parser.add_argument("--ssh", default="ventuno")
    parser.add_argument("--model", default="/tmp/lfm3-q8/LFM3-Omni-2B-Q8_0.gguf")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.out:
        if not (args.build and args.observer):
            parser.error("--out requires --build and --observer")
        capture(args)
    dest = args.out or args.verify
    records = evidence(dest)
    for filename, value in records.items():
        if args.out:
            save(dest / filename, value)
        else:
            wire.same(wire.capture.load(dest / filename), value, "ChangedEvidence " + filename)
    print(json.dumps(records["device-report.json"], indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, struct.error, subprocess.SubprocessError) as error:
        sys.exit(f"K1 capture failed: {error}")

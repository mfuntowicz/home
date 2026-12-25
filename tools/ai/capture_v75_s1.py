#!/usr/bin/env python3
"""Send the frozen --inputs challenges only. Preserve the RPC and loaded-image evidence.

    python3 -B tools/ai/capture_v75_s1.py --build BUILD --ssh ventuno --capture TRACE.json
    python3 -B tools/ai/test_v75_s1_primitives.py --capture TRACE.json --pins BUILD/pins.json -v
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import struct
import subprocess
import sys

if __package__:
    from . import build_v75_s1_probe as build
else:
    import build_v75_s1_probe as build

require = build.require
SELECTOR, ROUTE = 0x31535648, "v75-s1-primitives"
BLOCK = 128
NONE = 0xffffffff


def pack(challenge, build_id):
    require(challenge["schema"] == "v75.s1.primitives.v1" and challenge["requested"] == ROUTE, "wrong challenge")
    rows = [r["inputs"] for r in challenge["rows"]]
    tx = bytearray(struct.pack("<5I44x64s", 1, SELECTOR, secrets.randbits(32), rows[0]["rt"], rows[1]["rt"], build_id.encode()))
    for r in rows[:2]:
        tx += struct.pack("<32I64H", *r["table32"], *r["indices16"])
    for r in rows[2:7]:
        tx += struct.pack("<64I64H", *r["src32"], *r["src16"])
    for row, keys in zip(rows[7:], (("a16", "b16", "c16"), ("q16",), ("gate16", "positive16")), strict=True):
        for key in keys:
            tx += struct.pack("<64H", *row[key])
    trials = [r["inputs"] for r in challenge["failures"]]
    # An additional positive witness is retained only in the raw RPC. Without
    # it, a permanently disabled commit path would also pass every rejection.
    for t in [*trials, dict(trials[0], force_unavailable=False)]:
        lane, word = t["returned"] or (NONE, 0)
        tx += struct.pack("<4I112x256I", t["force_unavailable"], t["cancel_after"] or 0, lane, word, *t["gate"], *t["up"])
    require(len(tx) == 125 * BLOCK, "bad S1 request size")
    return tx


def invoke(host, directory, tx, trace, pins):
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_@.-]*", host), "invalid SSH host")
    options = ["-oBatchMode=yes", "-oConnectTimeout=10"]

    def remote(cmd, **kwargs):
        return subprocess.run(["ssh", *options, host, cmd], capture_output=True, timeout=30, **kwargs)

    tmp = remote('set -e; test "$(uname -m)" = aarch64; test -r /dev/fastrpc-cdsp; mktemp -d /tmp/v75-s1.XXXXXXXX',
                 check=True).stdout.decode().strip()
    require(re.fullmatch(r"/tmp/v75-s1\.[a-zA-Z0-9]{8}", tmp), "unexpected device path")
    sums = (f"{pins['loaded_host_sha256']}  {build.HOST}\n{pins['loaded_skeleton_sha256']}  {build.SKEL}\n"
            f"{sha256(tx).hexdigest()}  request.bin")
    check = f"sha256sum --status -c - <<'S1'\n{sums}\nS1\n"
    try:
        subprocess.run(["scp", *options, directory / build.HOST, directory / build.SKEL, f"{host}:{tmp}/"],
                       check=True, timeout=30)
        images = f"{build.HOST} {build.SKEL}"
        command = (f"set -eu; cd {tmp}; cat >request.bin; chmod 500 {build.HOST}; chmod 400 {build.SKEL}\n" + check +
                   "{ hostname; uname -a; cat /sys/devices/soc0/machine /proc/sys/kernel/random/boot_id; "
                   "cat /sys/class/remoteproc/remoteproc2/state /sys/class/remoteproc/remoteproc2/firmware; "
                   f"sha256sum request.bin {images}; }} >&2\n"
                   f"env -u LD_PRELOAD -u ADSP_LIBRARY_PATH DSP_LIBRARY_PATH={tmp} taskset -c 0-3 "
                   f"timeout -k 2s 10s strace -qq -f -y -s 0 --seccomp-bpf -o load "
                   f"-e trace=execve,openat,read,pread64,mmap,close -P {tmp}/{build.HOST} -P {tmp}/{build.SKEL} "
                   f"{tmp}/{build.HOST}\nsha256sum {images} >&2\n" + check + "cat load >&2")
        run = remote(command, input=tx)
        for suffix, data in ((".rpc.log", run.stderr), (".reply.bin", run.stdout)):
            with trace.with_suffix(suffix).open("xb") as f:
                f.write(data)
        sys.stderr.buffer.write(re.split(rb"(?m)^\d+ +execve\(", run.stderr, maxsplit=1)[0])
        require(not run.returncode, f"S1 device invocation failed (exit {run.returncode})")
        loader = run.stderr.decode()
        require(re.search(r'execve\("' + re.escape(tmp + "/" + build.HOST) + r'",.* = 0$', loader, re.M),
                "missing executed host")
        # Distinguish the FastRPC loader's read from our own O_NOFOLLOW hash.
        skeleton = re.escape(tmp + "/" + build.SKEL)
        require(re.search(r'openat\(.*"' + skeleton + r'",(?!.*O_NOFOLLOW).* = \d+<' + skeleton + '>', loader) and
                re.search(r'\bread\(\d+<' + skeleton + r'>,.* = [1-9]\d*$', loader, re.M), "missing FastRPC skeleton read")
        for line in sums.splitlines()[:2]:
            require(loader.splitlines().count(line) == 2, "image changed during invocation")
        return run.stdout, loader
    finally:
        remote(f"cd {tmp} && rm -f {build.HOST} {build.SKEL} request.bin load && rmdir {tmp}", check=True)


def decode(challenge, tx, rx, log, disassembly_sha, codegen):
    observed = len(rx) - (len(tx) - BLOCK)
    require(len(rx) == 227 * BLOCK and rx[:12] == tx[:12] and rx[observed:] == tx[BLOCK:],
            "stale reply or different DSP inputs")
    require("cdsp UNSIGNED_PD_SUPPORT id=1 rc=0 value=1" in log.splitlines() and
            "cdsp ARCH_VER id=6 rc=0 value=36213" in log.splitlines() and
            re.search(r"(?m)^cdsp HVX_SUPPORT_128B id=3 rc=0 value=[1-9]\d*$", log) and
            "&_dom=cdsp DSP_LIBRARY_PATH=" in log and "open_rc=0" in log and
            f"scalar=0x12010100 tx={len(tx)} rx={len(rx)} invoke_rc=0 close_rc=0" in log.splitlines(),
            "missing cDSP provenance")
    receipt, = re.findall(r"(?m)^build_id=(\w{64}) loaded_host_sha256=(\w{64}) loaded_skeleton_sha256=(\w{64})$", log)
    ident = rx[64:128].decode()
    require(ident == receipt[0], "host and DSP build IDs differ")
    loaded = dict(build_id=ident, loaded_host_sha256=receipt[1], loaded_skeleton_sha256=receipt[2],
                  disassembly_sha256=disassembly_sha)
    _, requested, _, selected, fallback, arch, width, owner, acquired, released, lock_rc, unlock_rc, end_tid, mod0, mod1, domain = struct.unpack_from("<10I2i4I", rx)
    require(owner == end_tid and domain == 3 and arch == 75 and width == 128, "wrong device or release thread")
    route = {SELECTOR: ROUTE, 0: None}
    lock = dict(thread=owner, acquired=acquired, released=released, acquire_rc=lock_rc, release_rc=unlock_rc)
    cursor = 2 * BLOCK

    def take(fmt):
        nonlocal cursor
        values = struct.unpack_from("<" + fmt, rx, cursor)
        cursor += struct.calcsize("<" + fmt)
        return list(values)

    rows = []
    for i, row in enumerate(challenge["rows"]):
        thread, serial = struct.unpack_from("<II", rx, BLOCK + 8 * i)
        if i < 2:
            out = dict(table_mod128=(mod0, mod1)[i], lo16=take("64H"), hi16=take("64H"))
        elif i < 7:
            out = dict(raw16=take("64H"), narrow16=take("64H"), raw_lo32=take("32I"), raw_hi32=take("32I"), wide32=take("64I"))
        elif i == 7:
            out = dict(mul_q16=take("64H"), add_q16=take("64H"), mul_h16=take("64H"), add_h16=take("64H"))
        elif i == 8:
            out = dict(h16=take("64H"))
        else:
            out = dict(finite16=take("64H"), negative16=take("64H"), inside16=take("64H"), difference16=take("64H"), selected16=take("64H"))
        rows.append(dict(**row, thread=thread, serial=serial, outputs=out))
    raw = dict(gate16=rows[-1]["inputs"]["gate16"], raw_negative16=take("64H"), raw_inside16=take("64H"))

    failures = []
    for i in range(11):
        req, sel, alt, status, operand, first, phase, published, commits, completed = take("10I88x")
        # The DSP retained the exact pre-transaction operands after the measured
        # rows, and returned the actual caller up image with each outcome.
        start = observed + (25 + i * 9 + 5) * BLOCK
        before, after = rx[start:start + 512], rx[cursor:cursor + 512]
        cursor += 512
        if i == 10:
            require((req, sel, alt, status, operand, first, phase, published, commits, completed) ==
                    (SELECTOR, SELECTOR, 0, 0, 0, NONE, 0, 512, 1, 128) and before != after, "no successful commit witness")
            break
        if status == 2:
            require(completed == 64, "cancelled outside checkpoint")
        out = dict(requested=route[req], selected=route[sel], fallback=route[alt],
                   status=("OK", "Unsupported", "Cancelled", "NonFinite", "HalfOverflow")[status],
                   operand=(None, "gate", "up", "product")[operand], first_lane=None if first == NONE else first,
                   rejected_at=("commit", "selection", "checkpoint", "original", "narrow", "product", "returned")[phase],
                   published_bytes=published, commits=commits, up_before_sha256=sha256(before).hexdigest(),
                   up_after_sha256=sha256(after).hexdigest())
        failures.append(dict(**challenge["failures"][i], outputs=out))
    require(cursor == observed, "bad reply layout")
    return dict(schema=challenge["schema"], kind="measured", promoted=False, build=loaded,
                requested=route[requested], selected=route[selected], device="cdsp", arch=arch, hvx_bytes=width,
                fallback=route[fallback], codegen=codegen, lock=lock, rows=rows, failures=failures), raw


def capture(directory, host, trace):
    pins = json.loads((directory / "pins.json").read_text())
    for key, name in (("build_id", "build-inputs.json"), ("loaded_host_sha256", build.HOST),
                      ("loaded_skeleton_sha256", build.SKEL), ("disassembly_sha256", "linked.asm")):
        require(build.digest(directory / name) == pins[key], "stale build: " + name)
    inputs = json.loads((directory / "build-inputs.json").read_text())
    header = Path(subprocess.check_output([build.CLANG, "-print-resource-dir"], text=True).strip()) / "include/hvx_hexagon_protos.h"
    codegen = build.audit(directory / "linked.asm", header, inputs)
    require(codegen == json.loads((directory / "codegen.json").read_text()), "codegen changed")
    challenge = json.loads(subprocess.check_output([sys.executable, "-B", build.AI / "test_v75_s1_primitives.py", "--inputs"]))
    tx = pack(challenge, pins["build_id"])
    with trace.with_suffix(".request.bin").open("xb") as f:
        f.write(tx)
    rx, log = invoke(host, directory, tx, trace, pins)
    record, raw = decode(challenge, tx, rx, log, build.digest(directory / "linked.asm"), codegen)
    require(record["build"] == pins, "loaded image mismatch")
    build.save(trace.with_suffix(".raw-compare.json"), raw)
    build.save(trace, record)
    print(json.dumps(dict(trace=str(trace), sha256=build.digest(trace), lock=record["lock"]), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--ssh", default="ventuno")
    parser.add_argument("--capture", type=Path, required=True)
    args = parser.parse_args()
    capture(args.build.resolve(), args.ssh, args.capture.resolve())

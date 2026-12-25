#!/usr/bin/env python3
"""Capture opt-in method 17 on Ventuno, or reconstruct a sealed directory offline.

Only --run loads FastRPC. Replay decodes the complete control/reply bytes and
checks their correspondence to every observation, not a reported RPC total.
Neither mode authenticates the hardware or authorizes promotion.
"""

import argparse
import hashlib
import json
import re
import struct
import sys
import time
from copy import deepcopy
from pathlib import Path

if __package__:
    from . import h5_mapping as mapping, h5_session as gate, h5_timer_runner as capture
else:
    import h5_mapping as mapping
    import h5_session as gate
    import h5_timer_runner as capture

require = capture.require
MODES = ("primary", "tail", "minimum", "traffic", "controls")
CHUNKS = {"primary": (256,), "tail": (384, 129), "minimum": (512, 128)}
TOOLCHAIN = "443d69222de81c39c48b8167acb5fafb6f9affdd"
TARGET = "aarch64-linux-gnu cortex_a78c ReleaseFast / hexagonv75 +hvx128 +hmx HOME_HMX_MAPPING HOME_HMX_SESSION"
SCRIPTS = ("h5_session_runner.py", "h5_session.py", "h5_mapping.py", "h5_timer_runner.py", "h5_timer_gate.py", "h5_profile_analyze.py")
LAYOUT = mapping._LAYOUTS["inventory"]
CAPACITIES = LAYOUT.capacities[:-1] + [35655680]
M, K, W = 7680, 2048, 15790080
M6, M17 = 0x06030200, 0x11010100
NEGOTIATE, REGISTER, EXECUTE, ACK, CHECK, CLOSE, ECHO = range(1, 8)
OPS = (None, "negotiate", "register", "execute", "ack", "check_epoch", "close", "echo")
CLASSES = (None, "setup", "setup", "data", "ack", "recovery", "teardown", "data")
REQ = struct.Struct("<7Q2I2Q")
IDS = "plan_id session_id epoch sequence_id sequence_no generation request_id"
REQUEST = IDS + " start_position valid_tokens cancel_token deadline_ns"
RESULT = IDS + " status failed_op routes end_position mapping finite output_offset output_bytes elapsed_ticks macs"
STEPS = ("power_client dcvs hvx_power hmx_power attr_init set_serialize set_vtcm set_hmx hvx_lock crm_acquire "
         "vtcm_query bind_scratch hmx_lock execute safe_point drain hmx_unlock crm_release hvx_unlock hmx_down hvx_down destroy").split()
LIMITATIONS = ("Diagnostic only; not a promotion or a performance result. Actual layer-8 Q8_0 weights with deterministic "
               "integer-ramp inputs, plain method 6 on a separate handle, no FFN fusion or CPU substitution. Only graph "
               "execution commands count as graph data submissions. Stress traffic is mapped echo, not 10,000 projections. "
               "The withheld-reply control delays host delivery, not firmware, and the reader-fault model is offline only. "
               "Reservation is derived; mapping limits are policy. Driver capacity, physical transfers, continuous peaks, "
               "unavailable firmware and sensors stay unknown. No licensed SDK, device authentication or decoder claim.")


def same(actual, expected, reason):
    require(mapping._identical(actual, expected), reason)


def uint(value, bits=64):
    require(type(value) is int and 0 <= value < 1 << bits, "invalid raw integer")
    return value


def digest(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "invalid digest")
    return value


def fields(data, keys, reason="unexpected fields"):
    require(type(data) is dict and data.keys() == set(keys.split()), reason)
    return data


def unpack(fmt, keys, raw, offset=0):
    return dict(zip(keys.split(), struct.unpack_from("<" + fmt, raw, offset), strict=True))


def hexbytes(value, size):
    require(type(value) is str and len(value) == 2 * size, "wrong wire length")
    raw = bytes.fromhex(value)
    require(raw.hex() == value, "noncanonical wire bytes")
    return raw


def envelope(schema, **observations):
    return dict(schema=f"h5.2c.{schema}.v1", kind="measured", promoted=False, **observations)


def scripts():
    return {name: capture.digest(Path(__file__).with_name(name)) for name in SCRIPTS}


def check_provenance(meta):
    fields(meta, "started_unix_ns argv board files scripts build_info dsp_lib timeout_s commands", "InvalidProvenance")
    require(uint(meta["started_unix_ns"]) and 0 < uint(meta["timeout_s"]) <= 3600, "InvalidProvenance")
    argv = meta["argv"]
    require(type(argv) is list and argv and all(mapping._text(a) for a in argv) and Path(argv[0]).name == "h5_session_runner.py"
            and any(a.split("=", 1)[0] == "--run" for a in argv), "InvalidProvenance")
    board = fields(meta["board"], "hostname machine kernel model cpus fastrpc cdsp_images sdk host_clock_resolution_ns")
    require(board["machine"] == "aarch64" and board["sdk"] is None and all(mapping._text(board[k]) for k in ("hostname", "kernel", "model"))
            and type(board["host_clock_resolution_ns"]) in (int, float) and 0 < board["host_clock_resolution_ns"] <= 1e9,
            "InvalidProvenance")
    for cpu in fields(board["cpus"], "0 1 2 3").values():
        require(cpu["CPU implementer"] == "0x41" and cpu["CPU part"] == "0xd4b" and "asimddp" in cpu["Features"].split(),
                "expected Cortex-A78C with dot product")
    mapping._artifact(board["fastrpc"])
    if board["cdsp_images"] is not None:
        require(type(board["cdsp_images"]) is list and board["cdsp_images"], "invalid firmware inventory")
        for item in board["cdsp_images"]:
            fields(item, "name firmware state file")
            require("cdsp" in item["name"].lower(), "wrong firmware")
            if item["file"] is not None:
                mapping._artifact(item["file"])
    lib = meta["dsp_lib"]
    require(lib.startswith("/") and not set(";:").intersection(lib), "expected trusted DSP directory")
    files = fields(meta["files"], "model probe skeleton")
    for f in files.values():
        mapping._artifact(f)
    require(files["model"]["sha256"] == capture.MODEL and files["model"]["bytes"] == 1846240768, "ModelMismatch")
    require(files["skeleton"]["path"] == str(Path(lib) / "libhome_hmx_probe.so"), "wrong skeleton path")
    build = meta["build_info"].splitlines()
    require(build[0] == "0.17.1" and any(TOOLCHAIN in line for line in build) and TARGET in build, "wrong build target")
    same(meta["scripts"], scripts(), "stale replay code")
    for name, sha in meta["scripts"].items():
        require(sha + "  tools/ai/" + name in build, f"unpinned {name}")
    for key, name in (("probe", "hmx_session"), ("skeleton", "libhome_hmx_probe.so")):
        require(files[key]["sha256"] + "  " + name in build, "stale " + name)
    for source in ("tools/ai/hmx_session.zig", "tools/ai/hmx_session_plan.zig", "tools/ai/hmx_session_wire.zig",
                   "src/engine/plan.zig", "dsp/hexagon/hmx/hmx_session_impl.h", "dsp/hexagon/hmx/hmx_session.h",
                   "dsp/hexagon/hmx/hmx_probe.c", "dsp/hexagon/hmx/hmx_gemm.c"):
        require(any(re.fullmatch(r"[0-9a-f]{64}  " + re.escape(source), line) for line in build), "missing source pin " + source)


def check_commands(meta):
    commands = meta["commands"]
    require(commands.keys() == set(MODES), "MissingBoardTraffic")
    last = 0
    for mode in MODES:
        cmd = fields(commands[mode], "argv timeout_s timed_out before env exit after stdout_sha256 stderr_sha256")
        same(cmd["argv"], ["taskset", "-c", "0-3", meta["files"]["probe"]["path"], mode], "wrong command")
        require(cmd["timed_out"] is False and uint(cmd["exit"]) == 0 and uint(cmd["timeout_s"]) == meta["timeout_s"], "failed capture")
        for stream in ("stdout_sha256", "stderr_sha256"):
            digest(cmd[stream])
        env = fields(cmd["env"], "DSP_LIBRARY_PATH HOME_LFM3_BACKBONE HOME_LFM3_MMPROJ HOME_LFM3_TOKENIZER LD_LIBRARY_PATH")
        require(env["DSP_LIBRARY_PATH"] == meta["dsp_lib"] and env["HOME_LFM3_BACKBONE"] == meta["files"]["model"]["path"]
                and env["HOME_LFM3_MMPROJ"] is env["HOME_LFM3_TOKENIZER"] is None, "wrong model environment")
        for key in ("before", "after"):
            snap = fields(cmd[key], "affinity at_ns policy temperatures_mc hotspot_mc fans")
            same(snap["affinity"], capture.AFFINITY, "wrong affinity")
            temps = snap["temperatures_mc"]
            if temps is not None:
                require(type(temps) is dict and temps and all(type(v) is int for v in temps.values()), "invalid temperatures")
            same(snap["hotspot_mc"], max(temps.values()) if temps else None, "wrong hotspot")
            if snap["policy"] is not None:
                for policy in fields(snap["policy"], "0 1 2 3").values():
                    fields(policy, "scaling_governor scaling_max_freq scaling_min_freq")
                    require(all(v is None or mapping._text(v) for v in policy.values()), "invalid power policy")
            require(last <= uint(snap["at_ns"]), "overlapping captures")
            last = snap["at_ns"]


def collect(args, run, meta):
    lib = args.dsp_lib.resolve(strict=True)
    meta.update(board=capture.board(), commands={}, files={}, dsp_lib=str(lib), scripts=scripts(), timeout_s=args.timeout,
                build_info=(args.build_info or args.probe.parent / "h5-session-build.txt").read_text())
    originals = {}
    for key, path in {"model": args.model, "probe": args.probe, "skeleton": lib / "libhome_hmx_probe.so"}.items():
        path = path.resolve(strict=True)
        originals[path] = path.stat()
        meta["files"][key] = capture.artifact(path)
    check_provenance(meta)
    for mode in MODES:
        try:
            capture.execute(run, meta, mode, [meta["files"]["probe"]["path"], mode], args.timeout)
        finally:
            for ext, key in ((".out", "stdout_sha256"), (".err", "stderr_sha256")):
                raw = run / (mode + ext)
                if raw.is_file():
                    meta["commands"][mode][key] = capture.digest(raw)
    for path, old in originals.items():
        new = path.stat()
        require((old.st_ino, old.st_size, old.st_mtime_ns) == (new.st_ino, new.st_size, new.st_mtime_ns),
                "changed during capture: " + path.name)


def decode_image(raw):
    require(len(raw) == 656, "wrong plan length")
    h = unpack("4IQ32s32s8I", "version byte_order byte_len packing_revision plan_id model_sha256 digest "
               "required_caps max_tokens op_count ops_offset tensor_count tensors_offset scratch_bytes alias_count", raw)
    require(h["digest"] == hashlib.sha256(raw[:56] + bytes(32) + raw[88:]).digest(), "unsealed plan")
    h["model_sha256"], h["digest"] = h["model_sha256"].hex(), h["digest"].hex()
    h["ops"] = [unpack("12I", "id code weight input output depends_on m k n last_m last_k last_n", raw, offset)
                for offset in (120, 168)]
    h["tensors"] = []
    for offset in range(216, 656, 88):
        v = unpack("4I3Q12I", "name_id slot mapping role generation offset extent dtype rank rows cols row_stride col_stride "
                   "scale_group scale_offset first_op last_op alias_slot rights", raw, offset)
        v.update(shape=[v.pop("rows"), v.pop("cols")], strides=[v.pop("row_stride"), v.pop("col_stride")])
        h["tensors"].append(v)
    return h


def resources(raw, sequence):
    steps = {name: unpack("QiI", "at_us rc thread", raw, 16 * i) for i, name in enumerate(STEPS)}
    requested, granted, grant, skip, reserved, context = struct.unpack_from("<6I", raw, 352)
    callback, bound, points, tid, release, idle = struct.unpack_from("<iIIIQQ", raw, 400)
    require(callback == 0 and points == 3 and grant == sequence and requested == 8 << 20, "bad resource trace")
    for name in ("crm_acquire", "vtcm_query", "hmx_lock", "hmx_unlock", "crm_release"):
        steps[name]["context"] = context
    steps["crm_acquire"]["requested_bytes"] = requested
    steps["vtcm_query"].update(grant_id=grant, granted_bytes=granted)
    steps["bind_scratch"].update(grant_id=grant, capacity=granted, bias_skip=skip, reservation_bytes=reserved)
    steps["execute"].update(grant_id=grant, issued=unpack("3I", "reads writes dma", raw, 376))
    steps["drain"]["completed"] = unpack("3I", "reads writes dma", raw, 388)
    return dict(execution_thread=tid, clock="HAP_perf_get_time_us", steps=steps,
                release_requested_us=release or None, release_bound_us=bound, idle_us=idle)


class Trace:
    """Consume all indexed events, never select only successful calls."""

    def __init__(self, run, meta, mode):
        cmd = meta["commands"][mode]
        self.mode = mode
        self.last = cmd["before"]["at_ns"]
        self.until = cmd["after"]["at_ns"]
        out, err = run / (mode + ".out"), run / (mode + ".err")
        require(capture.digest(out) == cmd["stdout_sha256"] and capture.digest(err) == cmd["stderr_sha256"], "raw trace changed")
        with err.open("rb") as f:
            require([line.strip() for line in f if line.startswith(b"cdsp UNSIGNED_PD_SUPPORT")] ==
                    [b"cdsp UNSIGNED_PD_SUPPORT id=1 rc=0 value=1"], "unconfirmed unsigned PD support")
        self.rows = iter(capture.rows(out))
        self.index = self.worker = self.mapped = 0
        self.calls = []
        self.fds = []
        start = self.take("start", "schema mode owner at_ns domain map_flags budget")
        self.owner = uint(start["owner"], 32)
        self.clock(start["at_ns"])
        require(self.owner and start["schema"] == "h5.2c.raw.v1" and start["mode"] == mode and uint(start["domain"]) == 3
                and uint(start["map_flags"]) == 3 and uint(start["budget"]) == 1536 << 20, "wrong session probe")

    def clock(self, value):
        require(self.last <= uint(value) <= self.until, f"{self.mode} #{self.index}: nonmonotone host clock")
        self.last = value
        return value

    def take(self, event, keys):
        row = fields(next(self.rows), "index event data")
        require(uint(row["index"]) == self.index and row["event"] == event, f"{self.mode} #{self.index}: expected {event}")
        self.index += 1
        return fields(row["data"], keys, f"{event}: unexpected fields")

    def finish(self):
        end = self.take("end", "at_ns events")
        self.clock(end["at_ns"])
        require(uint(end["events"]) == self.index and next(self.rows, None) is None, "lost or extra events")

    def open(self, mode, epoch, ident):
        self.kind, self.epoch, self.ident = mode, epoch, ident
        row = self.take("open", "epoch session_id mode rc")
        same(row, dict(epoch=epoch, session_id=ident, mode=mode, rc=0), "wrong remote open")
        return row["rc"]

    def rpc(self, scalar, sizes, *, held=False):
        raw = self.take("rpc", "scalar sizes request reply submit_ns worker_ns completed_ns returned_ns thread rc")
        same(raw["sizes"], sizes, "tensor resubmission or wrong ABI")
        require(uint(raw["scalar"]) == scalar and uint(raw["rc"]) == 0, "wrong FastRPC method or result")
        worker = uint(raw["thread"], 32)
        require(worker and worker != self.owner and self.worker in (0, worker), "wrong RPC worker")
        self.worker = worker
        if held:
            require(raw["submit_ns"] <= raw["worker_ns"] < self.last <= raw["returned_ns"]
                    and uint(raw["worker_ns"]) <= uint(raw["completed_ns"]) <= raw["returned_ns"], "wrong held-reply order")
        else:
            for key in ("submit_ns", "worker_ns", "completed_ns"):
                self.clock(raw[key])
        self.clock(raw["returned_ns"])
        require(uint(raw["submit_ns"]) < raw["returned_ns"], "empty RPC interval")
        return raw, hexbytes(raw["request"], sizes[0]), hexbytes(raw["reply"], sizes[1 if scalar == M17 else 3])

    def command(self, op, ticket=None, *, status=0, caps=3, epoch=None, held=False):
        req_bytes = 1000 if op == REGISTER else 112
        reply_bytes = {REGISTER: 104, EXECUTE: 800, NEGOTIATE: 128}.get(op, 64)
        raw, tx, rx = self.rpc(M17, [req_bytes, reply_bytes], held=held)
        header = struct.pack("<IIQQII", 1, op, self.epoch if epoch is None else epoch, self.ident, self.kind, caps)
        require(tx[:32] == rx[:32] == header, "foreign method-17 ticket")
        if op != REGISTER:
            expected = REQ.pack(*(uint(ticket[k]) for k in REQUEST.split())) if ticket is not None else bytes(80)
            require(tx[32:] == expected, "wrong request or ACK")
        if op == REGISTER and not status:
            self.mapped = len(self.fds)
        if op == CLOSE:
            self.mapped = 0
        base = unpack("4I2Q", "status arch input_bytes mapped request_id generation", rx, 32)
        q = ticket or {}
        same(base, dict(status=status, arch=75, input_bytes=req_bytes, mapped=self.mapped,
                        request_id=q.get("request_id", 0), generation=q.get("generation", 0)), "stale or failed reply")
        if status:
            require(not any(rx[64:]), "rejected command returned data")
        if self.mode in CHUNKS:
            self.calls.append(dict(id=len(self.calls) + 1, op=OPS[op], kind=CLASSES[op], request_id=q.get("request_id"),
                                   logical_ops=[17, 18] if op == EXECUTE else [], tensor_arg_bytes=0,
                                   packed_w_copy_bytes=0, rc=base["status"]))
        return raw, tx[32:], rx[64:], base

    def negotiate(self):
        _, _, rx, _ = self.command(NEGOTIATE)
        session = unpack("4I3Q6I", "version byte_order capabilities arch device_id epoch session_id max_mappings max_tensors "
                         "max_ops max_tokens max_position max_scratch", rx)
        same(session, dict(version=1, byte_order=0x01020304, capabilities=3, arch=75, device_id=75, epoch=self.epoch,
                           session_id=self.ident, max_mappings=8, max_tensors=5, max_ops=2, max_tokens=512,
                           max_position=32768, max_scratch=8 << 20), "capability mismatch")
        return session

    def allocate(self):
        require(not self.fds, "overlapping sessions")
        self.sizes = CAPACITIES if self.kind == 1 else [4096]
        for index, size in enumerate(self.sizes):
            row = self.take("map", "index fd bytes rc")
            fd = uint(row["fd"], 31)
            require(fd not in self.fds, "aliased mapping")
            same(row, dict(index=index, fd=fd, bytes=size, rc=0), "mapping failed")
            self.fds.append(fd)

    def sync(self, index, flags):
        same(self.take("sync", "index flags rc"), dict(index=index, flags=flags, rc=0), "missing cache handoff")

    def register(self, *, status=0):
        _, tx, rx, base = self.command(REGISTER, status=status)
        maps = []
        for i, size in enumerate(self.sizes):
            entry = unpack("3Q4I", "handle generation capacity rights alignment owner cache_policy", tx, 40 * i)
            writable = i == len(self.sizes) - 1
            same(entry, dict(handle=i + 1, generation=self.epoch, capacity=size, rights=3 if writable else 1,
                             alignment=128, owner=2 if writable else 1, cache_policy=1), "wrong live mapping")
            maps.append(entry)
        require(not any(tx[40 * len(maps):280]) and list(struct.unpack_from("<8I", tx, 280)) == self.fds + [0] * (8 - len(maps)),
                "wrong registered FDs")
        image = tx[312:]
        if self.kind == 2:
            require(not any(image) and not any(rx), "unexpected echo registration")
            return maps, None, rx, base
        return maps, decode_image(image), rx, base

    def accepted(self, request_id, sequence, n, position, timeout_ns):
        row = self.take("accept", "request at_ns")
        accepted = self.clock(row["at_ns"])
        q = row["request"]
        pair = self.kind == 1
        same(q, dict(plan_id=42 if pair else 0, session_id=self.ident, epoch=self.epoch, sequence_id=51,
                     sequence_no=sequence, generation=self.epoch + sequence if pair else request_id, request_id=request_id,
                     start_position=position, valid_tokens=n, cancel_token=request_id - 12 if pair else request_id,
                     deadline_ns=accepted + timeout_ns), "incorrect acceptance")
        return q, accepted

    def resolved(self, ticket, status):
        row = self.take("resolve", "request_id generation status at_ns published")
        when = self.clock(row["at_ns"])
        require((when >= ticket["deadline_ns"]) == (status == "DeadlineExceeded"), "late resolution")
        same(row, dict(request_id=ticket["request_id"], generation=ticket["generation"], status=status, at_ns=when,
                       published=status == "ok"), "wrong resolution")
        return row

    def close(self):
        if self.kind:
            self.command(CLOSE)
        for index in reversed(range(len(self.fds))):
            if self.kind == 2:
                self.sync(index, 3)
                self.sync(index, 7)
            same(self.take("unmap", "index fd bytes rc"), dict(index=index, fd=self.fds.pop(), bytes=self.sizes[index], rc=0),
                 "unconfirmed unmap")
        row = self.take("close", "epoch rc live_slots")
        same(row, dict(epoch=self.epoch, rc=0, live_slots=0), "unconfirmed remote close")
        return row


def input_digest(start, n):
    # Independent reconstruction of the host's exact binary32 challenge.
    # Each row has period 255; stream slices of one extended period.
    ramp = struct.pack(f"<{K + 255}f", *((i * 31) % 255 - 127 for i in range(K + 255)))
    view = memoryview(ramp)
    inverse = pow(31, -1, 255)
    sha = hashlib.sha256()
    for row in range(start, start + n):
        offset = 4 * (row * 17 * inverse % 255)
        sha.update(view[offset:offset + 4 * K])
    return sha.hexdigest()


def references(t, chunks):
    t.open(0, 0, 0)
    refs, hashes = {}, {}
    sequence = 0
    for tensor in mapping.TENSORS[16:18]:
        start = 0
        for n in chunks:
            sequence += 1
            _, tx, rx = t.rpc(M6, [24, W, 4 * K * n, 116, 4 * M * n])
            require(struct.unpack("<6I", tx) == (1, sequence, 0x80000007, M, K, n), "not plain prepacked method 6")
            p = struct.unpack("<4I12i4I3i6I", rx)
            require(p[:4] == (1, sequence, 0, 75) and p[4:7] == (0, 0, 0) and 0 in p[7:9] and p[9:12] == (0, 0, 0)
                    and p[14] == 0 and p[15] == -1 and p[16] and 0 < p[17] <= 8 << 20 and p[19] == 0x31494d48
                    and p[20:23] == (-1, -1, -1) and p[23] == n * M and p[28] == int(sequence != 1), "failed method 6")
            row = t.take("reference", "tensor start n input_sha256 sha256 packed_sha256")
            require(row["tensor"] == tensor and uint(row["start"]) == start and uint(row["n"]) == n and
                    row["input_sha256"] == input_digest(start, n), "reference binding mismatch")
            packed = digest(row["packed_sha256"])
            require(hashes.setdefault(tensor, packed) == packed, "method-6 weight changed")
            refs[tensor, start] = dict(device="cdsp", implementation="hmx.w8", method=f"0x{M6:08x}", mode=7,
                                       reply_bytes=len(rx), tag=rx[76:80].decode("ascii"), status=p[2], unlock_rc=p[14],
                                       profile_version=None, tensor=tensor, input_sha256=row["input_sha256"],
                                       m=M, k=K, n=n, checked=p[23], sha256=digest(row["sha256"]))
            start += n
    require(len(set(hashes.values())) == 2, "indistinguishable reference weights")
    t.close()
    return refs, hashes


def registration(t, hashes):
    samples = []
    at = 0
    t.allocate()
    for i in range(6):
        t.sync(i, 3)
        while at < len(LAYOUT.placements) and LAYOUT.placements[at][0] == i:
            tensor = mapping.TENSORS[at]
            row = t.take("pack", "tensor name_id mapping offset extent samples packed_sha256")
            sample = uint(row["samples"], 32)
            same(row, dict(tensor=tensor, name_id=at + 1, mapping=i, offset=LAYOUT.placements[at][1],
                           extent=mapping._w8(*mapping._INVENTORY[at])[2], samples=sample, packed_sha256=hashes.get(tensor)),
                 "bad GGUF tensor or packed weight")
            if tensor in hashes:
                samples.append(sample)
            at += 1
        t.sync(i, 7)
        same(t.take("readonly", "index rc"), dict(index=i, rc=0), "mutable segment")
    t.sync(6, 3)
    t.sync(6, 7)
    maps, image, rx, base = t.register()
    require(at == 153 and samples == list(struct.unpack_from("<2I", rx, 32)), "missing or changed weight")
    t.sync(6, 1)
    same(t.take("untouched", "bytes"), dict(bytes=CAPACITIES[-1]), "registration changed activation bytes")
    t.sync(6, 5)
    attest = dict(host_digest=image["digest"], dsp_digest=rx[:32].hex(), immutable=True, host_rc=0,
                  dsp_rc=base["status"], writes=0, epoch=t.epoch)
    return maps, image, attest, samples


def graph_turn(t, maps, refs, samples, number, start, n):
    if start:
        t.command(CHECK)
    t.sync(6, 3)
    t.sync(6, 7)
    before = t.take("input", "bytes sha256")
    ticket, accepted = t.accepted(99 + number, number, n, start, 5_000_000_000)
    raw, _, rx, _ = t.command(EXECUTE, ticket)
    dispatch = len(t.calls)
    completion = unpack("7Q6I4Q", RESULT, rx)
    products, controls = [], []
    for i, tensor in enumerate(mapping.TENSORS[16:18]):
        op = unpack("20I", "op_id mode tag status checked weight_handle weight_offset staged_w_bytes input_slot output_slot "
                    "offset written_bytes m k n x_packs panels weight_samples input_word dma_calls", rx, 144 + 80 * i)
        first = struct.unpack("<I", struct.pack("<f", (start * 17) % 255 - 127))[0]
        require(op.pop("weight_samples") == samples[i] and op.pop("input_word") == first and op.pop("dma_calls") == 0,
                "changed bindings or unexpected DMA")
        op.update(dispatch=dispatch, device="cdsp", implementation="hmx.w8", tensor=tensor,
                  tag=op["tag"].to_bytes(4, "little").decode("ascii"), input_sha256=before["sha256"],
                  epilogue="fp32", last_n=(op["n"] - 1) % 32 + 1)
        products.append(op)
        controls.append(refs[tensor, start])
    t.sync(6, 1)
    checked = t.take("guards", "checked_bytes changed_bytes input_sha256")
    offsets = [0, 128 + uint(before["bytes"]), *(op["offset"] + op["written_bytes"] for op in products)]
    guards = [dict(offset=a, checked_bytes=size, changed_bytes=uint(checked["changed_bytes"]))
              for a, size in zip(offsets, checked["checked_bytes"], strict=True)]
    readbacks = []
    for op in products:
        readback = t.take("readback", "slot offset bytes compared_words sha256")
        require(uint(readback.pop("compared_words")) == op["checked"], "missing exact comparison")
        readbacks.append(dict(readback, mapping=completion["mapping"]))
    t.sync(6, 5)
    t.command(ACK, ticket)
    resolved = t.resolved(ticket, "ok")
    require(t.last < ticket["deadline_ns"], "ACK outside deadline")
    turn = dict(dispatch=dispatch, submit_ns=raw["submit_ns"], returned_ns=raw["returned_ns"], request=ticket,
                completion=completion, bindings=maps, plan_digest=rx[112:144].hex(), input_before=before["sha256"],
                input_after=checked["input_sha256"], published_x_bytes=before["bytes"],
                acquired_y_bytes=sum(r["bytes"] for r in readbacks), ops=products, references=controls,
                resources=resources(rx[304:], number), readbacks=readbacks, guards=guards)
    return turn, accepted, resolved


def lifecycle(trace, worker, opened, closed, accepted, resolved):
    turn = trace["turns"][0]
    q, c, session = turn["request"], turn["completion"], trace["session"]
    epoch, ident = session["epoch"], session["session_id"]
    slot = trace["mappings"][6]["handle"]
    slot_id = dict(slot=slot, slot_generation=epoch)
    call = dict(request_id=q["request_id"], epoch=epoch)
    outputs = [op["output_slot"] for op in turn["ops"]]
    events = [
        dict(op="open", session_id=ident, epoch=epoch, rc=opened),
        dict(op="negotiate", version=session["version"], capabilities=session["capabilities"], arch=session["arch"],
             rc=trace["calls"][0]["rc"]),
        dict(op="register", epoch=epoch, plan_id=q["plan_id"], codes=[op["code"] for op in trace["plan"]["ops"]],
             outputs=[op["output"] for op in trace["plan"]["ops"]], **slot_id, host_rc=trace["registration"]["host_rc"],
             dsp_rc=trace["registration"]["dsp_rc"], writes=[]),
        dict(op="accept", **q, **slot_id, at_ns=accepted),
        dict(op="invoke", **call, thread=worker, at_ns=turn["submit_ns"]),
        dict(op="write", **call, slot=slot, generation=c["generation"], outputs=outputs),
        dict(op="reply", **call, generation=c["generation"], rc=c["status"], disposition="accept", at_ns=turn["returned_ns"]),
        dict(op="resolve", **{k: resolved[k] for k in ("request_id", "status", "published", "at_ns")}),
        dict(op="close", caller=1), dict(op="detach", epoch=epoch, rc=trace["calls"][-1]["rc"]),
        dict(op="dispose", **slot_id), dict(op="closed", caller=1, rc=closed["rc"]),
    ]
    return envelope("lifecycle", requested="graph-sync-fp32", clock="CLOCK_MONOTONIC", peek_retries=3, mutating=True,
                    committed_position=0, max_in_flight=1, transport="bounded_rpc", events=events)


def executor(t):
    chunks = CHUNKS[t.mode]
    model = t.take("model", "epoch sha256 bytes source count tokens transform")
    epoch = t.clock(model["epoch"])
    same(model, dict(epoch=epoch, sha256=capture.MODEL, bytes=1846240768, source=uint(model["source"]),
                     count=153, tokens=sum(chunks), transform=0), "wrong model")
    refs, hashes = references(t, chunks)
    opened = t.open(1, epoch, epoch + 1)
    session = t.negotiate()
    maps, image, attest, samples = registration(t, hashes)
    start = 0
    turns = []
    for number, n in enumerate(chunks, 1):
        turn, accepted, resolved = graph_turn(t, maps, refs, samples, number, start, n)
        turns.append(turn)
        start += n
    same(t.take("witness", "source committed"), dict(source=model["source"], committed=start), "lost Q8 mapping or wrong prefix")
    closed = t.close()
    t.finish()
    route = dict(requested="graph-sync-fp32", selected="graph-sync-fp32", reported="graph-sync-fp32",
                 transport="bounded_rpc", fallback=None, explicit_dma=False, fusion=False)
    trace = envelope("executor", dropped_events=0, route=route, session=session, host_clock="CLOCK_MONOTONIC",
                     packing_transform=model["transform"], model_bytes=model["bytes"], tokens=start, mappings=maps,
                     plan=image, registration=attest, calls=t.calls, turns=turns)
    if t.mode == "primary":
        return trace, lifecycle(trace, t.worker, opened, closed, accepted, resolved)
    return trace, None


def echo_open(t, epoch):
    opened = t.open(2, epoch, 1000 + epoch)
    t.negotiate()
    t.allocate()
    maps, _, _, base = t.register()
    t.sync(0, 1)
    initial = t.take("initial", "before_first_write")
    require(initial["before_first_write"] == "00" * 64, "cross-session residue")
    t.sync(0, 5)
    return dict(epoch=epoch, session_id=t.ident, slot=maps[0]["handle"], slot_generation=maps[0]["generation"],
                open_rc=opened, register_rc=base["status"], **initial, requests=[])


def challenge(t, number, sequence, *, deadline=1_000_000_000):
    t.sync(0, 3)
    t.sync(0, 7)
    raw = t.take("challenge", "input")["input"]
    words = 1 << ((number - 1) % 4)
    require(raw == struct.pack("<II", t.epoch, number).hex() * words, "wrong echo challenge")
    q, accepted = t.accepted(number, sequence, words, 0, deadline)
    return q, accepted, raw


def echo(t, number, sequence, cancel=False):
    q, accepted, payload = challenge(t, number, sequence)
    submit = cancelled = None
    replies = []
    if cancel:
        row = t.take("cancel", "at_ns cancel_token thread")
        cancelled = t.clock(row["at_ns"])
        same(row, dict(at_ns=cancelled, cancel_token=q["cancel_token"], thread=t.owner), "wrong cancellation")
    else:
        raw, _, _, base = t.command(ECHO, q)
        submit = raw["submit_ns"]
    t.sync(0, 1)
    data = t.take("echo", "output prefix suffix returned_generation")
    t.sync(0, 5)
    require(data["output"] == ("5a" * (len(payload) // 2) if cancel else payload) and data["prefix"] == "a5" * 16
            and data["suffix"] == "5a" * 16 and uint(data["returned_generation"]) == number, "bad echo, guard or slot")
    if not cancel:
        replies.append(dict(epoch=t.epoch, request_id=base["request_id"], generation=base["generation"],
                            output=data["output"], rc=base["status"], at_ns=raw["returned_ns"]))
    resolution = t.resolved(q, "cancelled" if cancel else "ok")
    request = dict(request_id=number, generation=q["generation"], accepted_ns=accepted, deadline_ns=q["deadline_ns"],
                   input=payload, submit_ns=submit, cancel_ns=cancelled, replies=replies,
                   resolutions=[{key: resolution[key] for key in ("request_id", "status", "at_ns")}],
                   guards=[data["prefix"], data["suffix"]], returned_generation=data["returned_generation"])
    return request, q


def traffic(t):
    cycles = []
    for epoch in range(1, 101):
        cycle = echo_open(t, epoch)
        for number in range(1, 102):
            request, _ = echo(t, number, number - int(number > 51), cancel=number == 51)
            cycle["requests"].append(request)
        end = t.close()
        cycle.update(close_rc=end["rc"], live_slots=end["live_slots"])
        cycles.append(cycle)
    t.finish()
    return cycles


def controls(t, primary):
    # A hostile registration is resealed, and differs from the accepted
    # specialization only in the second destination and the new epoch.
    opening = t.take("open", "epoch session_id mode rc")
    epoch = t.clock(opening["epoch"])
    same(opening, dict(epoch=epoch, session_id=epoch + 1, mode=1, rc=0), "wrong control open")
    t.kind, t.epoch, t.ident = 1, epoch, epoch + 1
    t.command(NEGOTIATE, caps=1, status=2)
    t.negotiate()
    t.allocate()
    t.sync(6, 3)
    t.sync(6, 7)
    _, image, _, _ = t.register(status=1)
    expected = deepcopy(primary["plan"])
    for view in expected["tensors"]:
        view["generation"] = epoch
    expected["ops"][1]["output"] = expected["ops"][0]["output"]
    expected["digest"] = image["digest"]  # already verified over the exact wire bytes
    same(image, expected, "wrong receiver negative control")
    # No acceptance event for an explicit attempt to use the rejected plan.
    # Its absolute deadline is opaque to the device.
    raw, tx, rx = t.rpc(M17, [112, 800])
    header = struct.pack("<IIQQII", 1, EXECUTE, epoch, epoch + 1, 1, 3)
    q = REQ.unpack_from(tx, 32)
    require(tx[:32] == rx[:32] == header and q[:-1] == (42, epoch + 1, epoch, 51, 1, epoch + 1, 100, 0, 256, 88)
            and q[-1] > raw["submit_ns"] and rx[32:] == struct.pack("<4I2Q", 1, 75, 112, 0, 100, epoch + 1) + bytes(736),
            "unregistered execution not rejected")
    t.sync(6, 1)
    same(t.take("untouched", "bytes"), dict(bytes=CAPACITIES[-1]), "receiver wrote before validation")
    t.sync(6, 5)
    t.close()
    echo_open(t, 101)
    _, first = echo(t, 1, 1)
    t.sync(0, 3)
    t.sync(0, 7)
    t.command(ECHO, first, status=3)
    t.command(ECHO, first, status=3, epoch=100)
    t.sync(0, 1)
    same(t.take("untouched", "bytes"), dict(bytes=4096), "stale submission wrote data")
    t.sync(0, 5)
    q, accepted, _ = challenge(t, 2, 2, deadline=25_000_000)
    hold = t.take("quarantine", "epoch mapped at_ns thread position")
    stamp = t.clock(hold["at_ns"])
    same(hold, dict(epoch=101, mapped=1, at_ns=stamp, thread=t.owner, position=0), "wrong quarantine")
    require(stamp >= q["deadline_ns"], "premature timeout")
    resolved = t.resolved(q, "DeadlineExceeded")
    same(t.take("joining", "epoch retained"), dict(epoch=101, retained=1), "missing concurrent close")
    late, _, _, _ = t.command(ECHO, q, held=True)
    require(accepted <= late["submit_ns"] < q["deadline_ns"] <= resolved["at_ns"] <= late["returned_ns"],
            "watchdog did not resolve independently")
    t.close()
    same(t.take("joined", "epoch live_slots"), dict(epoch=101, live_slots=0), "unconfirmed close join")
    echo_open(t, 102)
    echo(t, 1, 1)
    t.command(CLOSE)
    t.command(CHECK, status=3)
    t.close()
    t.finish()


def provenance(meta, submissions):
    files, board, commands = meta["files"], meta["board"], meta["commands"]
    before = commands["primary"]["before"]
    firmware = next((img["file"]["sha256"] for img in board["cdsp_images"] or () if img["file"]), None)
    return dict(source="board", transport="fastrpc", arch=75, host_clock="CLOCK_MONOTONIC", clock_unit="ns",
                board_traffic=submissions, raw_transport_sha256=commands["traffic"]["stdout_sha256"],
                fastrpc_sha256=board["fastrpc"]["sha256"], cdsp_image_sha256=firmware, sdk=board["sdk"],
                zig=meta["build_info"].splitlines()[0], hexagon_toolchain=TOOLCHAIN,
                power_policy=before["policy"], temperature_mc=before["hotspot_mc"], board=board["hostname"],
                host_sha256=files["probe"]["sha256"], skeleton_sha256=files["skeleton"]["sha256"],
                model_sha256=files["model"]["sha256"], model_bytes=files["model"]["bytes"],
                target="aarch64-linux-gnu", cpu="cortex_a78c", optimize="ReleaseFast", affinity=before["affinity"],
                threads=2)  # owner and synchronous invoker; not a CPU inference benchmark


def check_bindings(record):
    """Cross-check the normalized candidate. Only directory replay can rehash the raw bytes."""
    meta = record["provenance"]
    check_commands(meta)
    commands = meta["commands"]
    session = record["session"]
    primary = session["executor"]
    cycles = session["cycles"]
    submissions = sum(len(r["replies"]) for cycle in cycles for r in cycle["requests"])
    same(session["provenance"], provenance(meta, submissions), "ProvenanceMismatch")
    require(len(cycles) == 100 and submissions == 10000, "MissingBoardTraffic")
    cmd = commands["traffic"]
    for epoch, cycle in enumerate(cycles, 1):
        requests = cycle["requests"]
        require(cycle["epoch"] == epoch and cycle["session_id"] == 1000 + epoch and cycle["slot"] == 1
                and len(requests) == 101 and cmd["before"]["at_ns"] <= requests[0]["accepted_ns"]
                and requests[-1]["resolutions"][0]["at_ns"] <= cmd["after"]["at_ns"], "wrong traffic run")
        for i, request in enumerate(requests):
            require((request["cancel_ns"] is not None) == (i == 50) and len(request["input"]) == 16 << (i % 4)
                    and request["deadline_ns"] - request["accepted_ns"] == 1_000_000_000, "wrong stress workload")
    for mode, trace in zip(CHUNKS, [primary, *record["executor_traces"]], strict=True):
        cmd = commands[mode]
        epoch = trace["session"]["epoch"]
        require(cmd["before"]["at_ns"] <= epoch < cmd["after"]["at_ns"] and trace["session"]["session_id"] == epoch + 1,
                "wrong graph epoch")
        for i, turn in enumerate(trace["turns"], 1):
            req = turn["request"]
            require(epoch < turn["submit_ns"] < turn["returned_ns"] <= cmd["after"]["at_ns"] and
                    req["generation"] == epoch + i and req["request_id"] == 99 + i and req["sequence_id"] == 51 and
                    req["cancel_token"] == 87 + i and turn["input_before"] == input_digest(req["start_position"], req["valid_tokens"]),
                    "wrong projection binding")
    events = record["lifecycle"]["events"]
    first = primary["turns"][0]
    require(events[3]["at_ns"] + 5_000_000_000 == first["request"]["deadline_ns"] and
            events[4]["at_ns"] == first["submit_ns"] and events[6]["at_ns"] == first["returned_ns"] and
            events[7]["at_ns"] <= commands["primary"]["after"]["at_ns"], "LifecycleMismatch")


def candidate(run, meta):
    """Consume only fixed filenames under run; recorded command paths are never followed."""
    check_provenance(meta)
    check_commands(meta)
    primary, events = executor(Trace(run, meta, "primary"))
    other = [executor(Trace(run, meta, mode))[0] for mode in ("tail", "minimum")]
    cycles = traffic(Trace(run, meta, "traffic"))
    controls(Trace(run, meta, "controls"), primary)
    data = sum(len(r["replies"]) for cycle in cycles for r in cycle["requests"])
    session = envelope("session", dropped_events=0, provenance=provenance(meta, data),
                       policy=dict(mapped_budget_bytes=1536 << 20, segment_limit_bytes=256 << 20, max_mappings=8),
                       unobserved=dict(driver_capacity_bytes=None, kernel_smmu_iovas=None, physical_dram_bytes=None,
                                       driver_dma_bytes=None, continuous_peak_pss_bytes=None, vtcm_scratch_peak_bytes=None),
                       limitations=LIMITATIONS, executor=primary, cycles=cycles)
    return envelope("candidate", provenance=meta, session=session, executor_traces=other, lifecycle=events, limitations=LIMITATIONS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", type=Path, help="new board capture directory")
    mode.add_argument("--replay", type=Path, help="offline reconstruction; never opens FastRPC")
    for key in ("model", "probe", "dsp-lib", "build-info"):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--timeout", type=int, default=180, help="independent process deadline, seconds per mode")
    args = parser.parse_args()
    if args.replay:
        report = gate.validate_measured_capture(args.replay)
    else:
        if not (args.model and args.probe and args.dsp_lib and 0 < args.timeout <= 3600):
            parser.error("--run requires --model --probe --dsp-lib and a timeout from 1 to 3600 seconds")
        run = args.run.resolve()
        run.mkdir(mode=0o700)
        meta = {"started_unix_ns": time.time_ns(), "argv": sys.argv}
        try:
            collect(args, run, meta)
            data = candidate(run, meta)
            capture.save(run / "candidate.json", data)
            report = gate.validate_measured_candidate(data)
            capture.save(run / "analysis.json", report)
        finally:
            capture.save(run / "metadata.json", meta)
            capture.save(run / "manifest.json", capture.manifest(run))
            (run / "manifest.sha256").write_text(capture.digest(run / "manifest.json") + "\n")
        report = gate.validate_measured_capture(run)
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, StopIteration, OverflowError, struct.error) as error:
        print(f"h5_session_runner: BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1)

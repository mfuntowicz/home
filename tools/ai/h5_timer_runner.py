#!/usr/bin/env python3
"""Capture H5.2A on Ventuno, or recheck a capture offline with --replay.

Use a new --run directory. Stock omni-bench reproductions and auxiliary
instrumented samples are separate observations. A candidate is not a review
receipt or a promotion decision. No simulated transport or substituted clocks.
"""

import argparse
import ctypes
import hashlib
import json
import math
import os
import platform
import re
import struct
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

if __package__:
    from . import h5_profile_analyze as profiles, h5_timer_gate as gate
else:
    import h5_profile_analyze as profiles
    import h5_timer_gate as gate


HOST = {"source": "CLOCK_MONOTONIC", "unit": "ns", "bits": 64, "ticks_per_us": 1000}
DSP = {"source": "HAP_perf_get_time_us", "unit": "us", "bits": 32, "ticks_per_us": 1}
MODEL = "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4"
ROUTES = {"m6": "hmx-q8-method6", "m14": "hmx-q8-method14", "cpu": "cpu"}
CONTROLS = ("projection", "mapped_minimal", "no_payload", "reuse_one", "reuse_many")
OPS = {"no_payload": 1, "empty_loop": 2, "timer_read": 3, "mapped_minimal": 4,
       "reuse_one": 4, "reuse_many": 4, "projection": 5, "warmup": 5, "batch": 5}
AFFINITY = [0, 1, 2, 3]
MASK = (1 << 32) - 1


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as f:
        sha = hashlib.sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()


def artifact(path):
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": digest(path)}


def save(path, data):
    with path.open("x", encoding="utf-8") as f:
        json.dump(data, f, sort_keys=True, allow_nan=False, separators=(",", ":"))
        f.write("\n")


def unique(items):
    value = dict(items)
    require(len(value) == len(items), "duplicate field in raw capture")
    return value


def load(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def rows(path):
    with path.open(encoding="utf-8") as f:
        for line in f:
            yield json.loads(line, object_pairs_hook=unique)


def read_sensor(path):
    try:
        return path.read_text().strip("\0\n ") or None
    except OSError:
        return None


def sensors():
    temperatures = {}
    fans = {}
    for group, glob in (("thermal", "thermal_zone*/temp"), ("hwmon", "hwmon*/temp*_input")):
        for path in (Path("/sys/class") / group).glob(glob):
            value = read_sensor(path)
            if value and re.fullmatch(r"-?\d+", value):
                temperatures[str(path)] = int(value)
    for glob in ("hwmon*/fan*_input", "hwmon*/pwm[0-9]"):
        for path in Path("/sys/class/hwmon").glob(glob):
            fans[str(path)] = read_sensor(path)
    policy = {}
    for cpu in AFFINITY:
        base = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq")
        policy[str(cpu)] = {k: read_sensor(base / k) for k in ("scaling_governor", "scaling_min_freq", "scaling_max_freq")}
    return {"temperatures_mc": temperatures or None, "fans": fans or None,
            "hotspot_mc": max(temperatures.values(), default=None), "policy": policy,
            "affinity": sorted(os.sched_getaffinity(0)), "at_ns": time.monotonic_ns()}


def board():
    require(sys.platform == "linux" and platform.machine() == "aarch64", "capture requires AArch64 Linux")
    os.sched_setaffinity(0, AFFINITY)
    require(sorted(os.sched_getaffinity(0)) == AFFINITY, "cannot pin cores 0-3")
    cpus = {}
    for block in Path("/proc/cpuinfo").read_text().split("\n\n"):
        info = {k.strip(): v.strip() for k, _, v in (line.partition(":") for line in block.splitlines())}
        if info.get("processor") in map(str, AFFINITY):
            cpus[info["processor"]] = {k: info.get(k) for k in ("CPU implementer", "CPU part", "Features")}
    require(len(cpus) == 4 and all(c["CPU implementer"] == "0x41" and c["CPU part"] == "0xd4b" and
                                   "asimddp" in (c["Features"] or "").split() for c in cpus.values()),
            f"expected Cortex-A78C with dot product on cores 0-3; observed {cpus}")
    images = []
    for path in Path("/sys/class/remoteproc").glob("remoteproc*"):
        name = read_sensor(path / "name")
        if name and "cdsp" in name.lower():
            fw = read_sensor(path / "firmware")
            image = Path("/lib/firmware") / fw if fw else None
            images.append({"name": name, "firmware": fw, "state": read_sensor(path / "state"),
                           "file": artifact(image) if image and image.is_file() and os.access(image, os.R_OK) else None})
    # Resolve the runtime selected by this process's dynamic loader, without
    # opening any session. Each probe selects unsigned PD before its first RPC.
    runtime = ctypes.CDLL("libcdsprpc.so.1")
    addr = ctypes.cast(runtime.remote_handle64_invoke, ctypes.c_void_p).value
    library = None
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split(maxsplit=5)
        lo, hi = (int(s, 16) for s in fields[0].split("-"))
        if lo <= addr < hi and len(fields) == 6:
            library = artifact(Path(fields[5]))
            break
    return {"hostname": platform.node(), "model": read_sensor(Path("/proc/device-tree/model")),
            "kernel": platform.release(), "machine": platform.machine(), "cpus": cpus,
            "cdsp_images": images or None, "fastrpc": library, "sdk": None,
            "host_clock_resolution_ns": time.clock_getres(time.CLOCK_MONOTONIC) * 1e9}


def execute(run, meta, name, args, timeout, *, cpu=False):
    env = os.environ.copy()
    for key in ("HOME_LFM3_MMPROJ", "HOME_LFM3_TOKENIZER", "DSP_LIBRARY_PATH"):
        env.pop(key, None)
    env["HOME_LFM3_BACKBONE"] = meta["files"]["model"]["path"]
    if not cpu:
        env["DSP_LIBRARY_PATH"] = meta["dsp_lib"]
    cmd = ["taskset", "-c", "0-3", *map(str, args)]
    log = {"argv": cmd, "timeout_s": timeout, "timed_out": False, "before": sensors(),
           "env": {k: env.get(k) for k in ("HOME_LFM3_BACKBONE", "HOME_LFM3_MMPROJ", "HOME_LFM3_TOKENIZER",
                                            "DSP_LIBRARY_PATH", "LD_LIBRARY_PATH")}}
    meta["commands"][name] = log
    with (run / (name + ".out")).open("xb") as out, (run / (name + ".err")).open("xb") as err:
        try:
            result = subprocess.run(cmd, env=env, stdout=out, stderr=err, timeout=timeout, check=False)
            log["exit"] = result.returncode
        except subprocess.TimeoutExpired:
            log.update({"exit": None, "timed_out": True})
        finally:
            log["after"] = sensors()
    require(log["exit"] == 0, f"{name} timeout or failure; retained {name}.out and {name}.err")


def collect(args, run, meta):
    meta.update({"board": board(), "pairs": args.pairs, "thermal_limit_mc": args.thermal_limit_mc,
                 "dsp_lib": str(args.dsp_lib.resolve(strict=True)), "commands": {}, "files": {}})
    require(not set(";:").intersection(meta["dsp_lib"]), "expected a single trusted DSP directory")
    paths = {"model": args.model, "stock": args.bench, "probe": args.probe, "observer": args.observer,
             "skeleton": args.dsp_lib / "libhome_hmx_probe.so"}
    originals = {}
    for name, path in paths.items():
        path = path.resolve(strict=True)
        stat = path.stat()
        originals[path] = stat
        meta["files"][name] = artifact(path)
    model = meta["files"]["model"]
    require(model["sha256"] == MODEL and model["bytes"] == 1846240768, "wrong Q8_0 backbone")
    build = (args.build_info or args.probe.parent / "h5-timer-build.txt").read_text()
    for name, filename in (("stock", "omni-bench"), ("probe", "hmx_calibrate"),
                           ("observer", "h5_timer_bench"), ("skeleton", "libhome_hmx_probe.so")):
        require(meta["files"][name]["sha256"] + "  " + filename in build.splitlines(), f"stale build: {name}")
    meta["build_info"] = build
    meta["scripts"] = {Path(p).name: digest(Path(p)) for p in (__file__, gate.__file__, profiles.__file__)}
    files = meta["files"]
    bench = files["stock"]["path"]
    execute(run, meta, "help", [bench, "--help", "--json"], 10, cpu=True)
    help_text = load(run / "help.out")["help"]
    flags = ["--threads", "4", "--no-placement", "--warmup", "1", "--iterations", "2",
             "--long-prefill", "256", "--long-decode", "128", "--json"]
    for flag in [*flags, "--hmx-q8", "--profile-out"]:
        if flag.startswith("--"):
            require(flag in help_text, "unsupported stock flag: " + flag)
    execute(run, meta, "calibration", [files["probe"]["path"]], args.timeout)
    # Reject missing work or broken timing before paying for the three modes.
    controls(run)
    for role in ROUTES:
        stock = [bench, *flags]
        if role != "cpu":
            stock.append("--hmx-q8")
        if role == "m14":
            stock += ["--profile-out", run / "stock-profile.json"]
        execute(run, meta, "stock-" + role, stock, args.timeout, cpu=role == "cpu")
    for role in ROUTES:
        observer = [files["observer"]["path"], role, args.pairs]
        if role == "m14":
            observer += ["--profile-out", run / "profile"]
        execute(run, meta, "aux-" + role, observer, args.timeout, cpu=role == "cpu")
    for path, before in originals.items():
        after = path.stat()
        require((before.st_ino, before.st_size, before.st_mtime_ns) == (after.st_ino, after.st_size, after.st_mtime_ns),
                f"changed during capture: {path.name}")


def elapsed(start, end):
    require(all(type(t) is int and 0 <= t <= MASK for t in (start, end)), "invalid u32 clock")
    return (end - start) & MASK


def f32_bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def expected_checksum(row):
    req, mapping = row["request"], row["mapping"]
    m, k = req["m"], req["k"]
    first, last = 1 + mapping % 7, 1 + (mapping + (m - 1) // 32) % 7
    if req["op"] == 4:
        check = req["sequence"]
        tail = 0 if m == 16 else last * ((k - 1) % 2048 + 1)
        for word in (first * 0x01010101, tail, f32_bits(127), f32_bits(-127)):
            check = ((check ^ word) * 16777619) & MASK
        return check
    check = 0
    for _ in range(req["repeats"]):
        check = (((check ^ f32_bits(first * 127 * k)) * 16777619) & MASK) ^ f32_bits(-last * 127 * k)
    return check


def window(row):
    reply = row["reply"]
    start, end = reply["start"], reply["end"]
    # A conservative tick at EACH endpoint, not a variance or a bound on
    # scheduling noise. The 8s watchdog excludes a second 2^32-us rollover.
    result = {"source": DSP["source"], "repeats": reply["repeats"], "start": start, "end": end,
              "wraps": int(end < start), "uncertainty_ticks": 2}
    if row["series"] == "batch":
        count = reply["completed"]
        result.update({"inputs": [row["mapping"]] * count,
                       "checksum": {"expected": row["expected_checksum"], "observed": reply["checksum"]},
                       "completions": [{"seq": i, "tick": t, "status": "ok"} for i, t in enumerate(reply["completion"][:count])],
                       "fence": {"through": count - 1, "tick": reply["fence"], "status": "ok"}})
    return result


def controls(run):
    path = run / "calibration.out"
    calibration = {"id": digest(path), "clock": DSP, "warmups": 1, "timer_read": [], "empty_loop": [], "batches": []}
    series = {key: [] for key in CONTROLS}
    timers = defaultdict(list)
    batches = {}
    previous_return = 0
    retained = False
    for seq, row in enumerate(rows(path), 1):
        req, rep, name = row["request"], row["reply"], row["series"]
        op = OPS[name]
        require(req["version"] == rep["version"] == 1 and req["sequence"] == rep["sequence"] == seq and
                req["op"] == rep["op"] == op and req["repeats"] == rep["repeats"] and
                rep["arch"] == 75 and rep["status"] == 0, "calibration ABI or status")
        require(previous_return <= row["submit"] <= row["worker"] <= row["worker_return"] <= row["returned"], "worker timeline")
        previous_return = row["returned"]
        entry, exit_tick = rep["entry"], rep["exit"]
        duration = elapsed(entry, exit_tick)
        require(duration * 1000 <= row["worker_return"] - row["worker"] < 8_000_000_000, "impossible native RPC duration")
        if op in (2, 3, 5):
            require(elapsed(entry, rep["start"]) + elapsed(rep["start"], rep["end"]) <= duration, "window outside handler")
        size = req["repeats"]
        if op >= 4:
            m, k, n = req["m"], req["k"], req["n"]
            shape = (m, k, n)
            weight = ((m + 31) // 32) * (((k + 31) // 32) * 1024 + ((k + 2047) // 2048) * 256)
            require(1 <= size <= 64 and (size == 1 or name == "batch") and row["scalar"] == 0x0F030200 and
                    row["ranges"] == [weight, 4 * k * n, 4 * m * n] and
                    expected_checksum(row) == row["expected_checksum"] == rep["checksum"], "mapped work proof")
        else:
            require(row["scalar"] == 0x0F010100 and row["mapping"] is None and not row["ranges"] and
                    req["m"] == req["k"] == req["n"] == 0 and 1 <= size <= 1 << 24 and (op != 1 or size == 1), "control payload")
        if op == 5:
            require(rep["lock_rc"] == rep["unlock_rc"] == 0 and rep["tag"] == 0x31494D48 and rep["checked"] == m * n and
                    rep["completed"] == size and rep["reused"] == int(retained) and len(rep["completion"]) == 64, "bad W8 completion")
            retained = True
            times = [rep["acquire"], rep["start"], *rep["completion"][:size], rep["fence"], rep["end"], rep["release"], exit_tick]
            offsets = [elapsed(entry, tick) for tick in times]
            require(offsets == sorted(offsets), "out-of-order completion or early fence")
        else:
            require(rep["lock_rc"] == rep["unlock_rc"] == -1 and rep["completed"] == 0, "unexpected control lock")
        if name == "warmup":
            require(shape not in batches and row["seq"] == len(batches), "missing or duplicate warmup")
            batches[shape] = (row["mapping"], [])
        elif name == "batch":
            mapping, sweep = batches[shape]
            require(mapping == row["mapping"] and row["seq"] == len(sweep) and size == 2 << len(sweep), "batch sweep sequence")
            sweep.append(window(row))
        elif name in ("empty_loop", "timer_read"):
            sweep = timers[name]
            require(retained and row["seq"] == len(sweep) and size == 1 << (14 + len(sweep)), "timer sweep sequence")
            sweep.append(window(row))
        else:
            locked = name == "projection"
            series[name].append({
                "seq": row["seq"], "mapping": row["mapping"], "ranges": row["ranges"],
                "coherent": True, "validated": True, "status": "ok",
                "host": {"source": HOST["source"], "submit": row["submit"], "worker": row["worker"],
                         "return": row["returned"], "cache_ns": None},
                "dsp": {"source": DSP["source"], "entry": entry, "exit": exit_tick, "wraps": int(exit_tick < entry),
                        "acquire": rep["acquire"] if locked else None, "locked_start": rep["start"] if locked else None,
                        "locked_end": rep["end"] if locked else None, "release": rep["release"] if locked else None},
            })
    for read, empty in zip(timers["timer_read"], timers["empty_loop"], strict=True):
        if min(elapsed(w["start"], w["end"]) for w in (read, empty)) >= 1000:
            calibration["timer_read"].append(read)
            calibration["empty_loop"].append(empty)
    require(len(batches) == 6, "incomplete warm shape sweep")
    logical = padded = 0
    for shape, (_, sweep) in batches.items():
        windows = [w for w in sweep if elapsed(w["start"], w["end"]) >= 1000]
        physical = [(d + 31) // 32 * 32 for d in shape]
        repeats = sum(w["repeats"] for w in windows)
        logical += math.prod(shape) * repeats
        padded += math.prod(physical) * repeats
        calibration["batches"].append({"shape": list(shape), "padded_shape": physical, "windows": windows})
    calibration["claim"] = {"basis": "fenced_batch_wall", "logical_macs": logical, "padded_macs": padded, "ops_per_mac": 2}
    residual = sum(c["host"]["return"] - c["host"]["submit"] - 1000 * elapsed(c["dsp"]["locked_start"], c["dsp"]["locked_end"])
                   for c in series["projection"])
    transport = {"host_clock": HOST, "calibration": calibration, "calibration_id": calibration["id"], "controls": series,
                 "claim": {"basis": "difference_of_native_durations", "category": "unattributed", "residual_ns": residual,
                           "possible_components": ["driver", "cache", "worker", "dsp_setup"], "driver_dma": None,
                           "physical_dram_bytes": None}}
    gate.validate_transport(transport)
    return transport


def timeline(sample, profile):
    """Check every raw stage/projection span before exporting coarse phases."""
    ticks, events = sample["ticks"], profile["events"]
    marks = [t["ns"] for t in ticks]
    require(len(marks) >= 7 and sample["start"] <= marks[0] and marks[-1] <= sample["end"] and
            marks == sorted(marks) and marks[-1] - marks[0] == profile["total_ns"], "profile endpoints")
    # Each new counter is visible on the clock read AFTER the scope's closing
    # read. Match that duration to a real opening mark, never an assumed gap.
    previous = marks[0]
    seen = set()
    stages = completed = 0
    for i, tick in enumerate(ticks):
        delta = tick["stage_ns"] - stages
        count = tick["projections"] - completed
        require(delta >= 0 and count in (0, 1) and not (count and delta), "ambiguous clock attribution")
        if count or delta:
            wall = events[completed]["wall_ns"] if count else delta
            end = marks[i - 1]
            require(end - wall in seen and end - wall >= previous, "overlap or missing raw clock mark")
            previous = end
        seen.add(marks[i])
        stages, completed = tick["stage_ns"], tick["projections"]
    require(stages == sum(profile["stages"].values()) and completed == len(events), "dropped host events")
    covered = stages + sum(e["wall_ns"] for e in events)
    require(100 * covered >= 95 * (sample["end"] - sample["start"]), "under 95% disjoint host coverage")
    # Single N=256 panel. projectLast times output norm, input binding, then
    # the CPU head. Body is the mixed 24-layer region, NOT projection time.
    require(marks[-6] - marks[-7] == profile["stages"]["output_norm"] and
            marks[-2] - marks[-3] == events[-1]["wall_ns"] and
            ticks[-7]["projections"] == len(events) - 1, "unrecognized final head boundary")
    return [{"id": "body", "start": marks[0], "end": marks[-7]},
            {"id": "cpu_stages", "start": marks[-7], "end": marks[-3]},
            {"id": "head", "start": marks[-3], "end": marks[-2]}]


def route(role, sample, events):
    wire = sample["wire"]
    require(len(wire) == (0 if role == "cpu" else 153), "wrong number of actual RPCs")
    result = []
    for seq, event in enumerate(events):
        m, k, n = event["m"], event["k"], event["n"]
        require(event["seq"] == seq and event["dtype"] == "Q8_0", "wrong dispatch sequence or dtype")
        if event["path"] == "hmx":
            record = wire[seq]
            req = record["request"]
            # Warmup executes the same 153 calls. Normalize only after checking
            # both the request and actual reply sequence, not by enumeration.
            origin = 153 * sample["iteration"] + 1
            require(req["version"] == record["version"] == 1 and record["arch"] == 75 and req["mode"] == 0x80000007 and
                    req["sequence"] == origin + seq and (req["m"], req["k"], req["n"]) == (m, k, n), "wire mismatch")
            fields = {"device": "cdsp", "implementation": "hmx.w8", "mode": req["mode"] & 0x7fffffff,
                      "method": f"0x{record['method']:08x}", "reply_bytes": record["reply_bytes"],
                      "tag": record["tag"].to_bytes(4, "little").decode("ascii"), "profile_version": record["profile_version"],
                      "completed_seq": record["sequence"] - origin, "status": record["status"],
                      "unlock_rc": record["unlock_rc"], "checked": record["checked"]}
        else:
            require(event["path"] == "cpu" and event.get("hmx") is None, "unexpected accelerator")
            # CPU dispatch records only successful synchronous products, after
            # shape and nonfinite checks; no CPU wire status or tag exists.
            fields = {"device": "cpu", "implementation": "cpu.q8_0", "mode": None, "method": None,
                      "reply_bytes": None, "tag": None, "profile_version": None, "completed_seq": event["seq"],
                      "status": 0, "unlock_rc": None, "checked": m * n}
        result.append(dict(fields, seq=seq, m=m, k=k, n=n))
    selected = {0x06030200: ROUTES["m6"], 0x0e030200: ROUTES["m14"]}[wire[0]["method"]] if wire else "cpu"
    record = {"requested": ROUTES[role], "selected": selected, "reported": ROUTES[role], "reason": None,
              "profile_out": role == "m14", "events": result}
    gate.validate_route(record)
    return record


def activity(report):
    hmx = report["hmx"]
    dsp = hmx["dsp"]
    proxy = dsp["hmx_active_us"]
    return {"definition": "software_issue_to_drain_including_wait", "aggregation": "nested_nonadditive",
            "issue_to_drain_us": proxy, "issue_sync_minus_proxy_us": dsp["hmx_issue_us"] + dsp["hmx_sync_us"] - proxy,
            "capture_pct": round(proxy * 100000 / report["total_ns"], 3),
            "projection_pct": round(proxy * 100000 / hmx["wall_ns"], 3),
            "busy_cycles": None, "utilization_pct": None, "decision_metric": "fenced_wall",
            "estimate_tmac_s": 17.96, "estimate_status": "unverified", "individual_dsp_spans_us": None}


def stock(run):
    result = {}
    for role in ROUTES:
        data = load(run / f"stock-{role}.out")
        require(data["backend"] == ("cpu" if role == "cpu" else "cpu+hmx-w8a8-q8") and data["threads"] == 4 and
                data["placement_requested"] == data["placement_applied"] == "default" and data["warmup"] == 1 and
                data["iterations"] == 2 and data["models"]["lfm3_text"]["dtype"] == "Q8_0", "stock configuration")
        stages = {s["name"]: s for s in data["stages"] if s["status"] == "measured"}
        pre, dec = stages["lfm3_text_prefill_long"], stages["lfm3_text_decode_after_prefill"]
        require(pre["metrics"]["tokens"] == dec["metrics"]["prefill_tokens"] == 256 and dec["metrics"]["tokens"] == 128,
                "stock workload")
        result[role] = {"prefill_median_ns": pre["median_ns"], "decode_median_ns": dec["median_ns"],
                        "top_token": data["long_prefill_top_token"]}
    report = profiles.analyze(load(run / "stock-profile.json"), 128000, 0.95, 256)
    require(report["path_counts"] == {"hmx": 153, "cpu": 1} and report["logits"]["head"]["path"] == "cpu", "stock m14 placement")
    result["m14"].update({"profile": report, "activity": activity(report)})
    return result


def settings(meta, role, header):
    require(header["schema"] == "h5.2a.prefill.v1" and header["role"] == role and header["pairs"] == meta["pairs"] and
            header["optimize"] == "fast" and header["seed"] == 0, "observer configuration")
    prompt = [5148, 91636, 443, 46924, 324, 443, 26883, 22]
    require(header["input_ids"] + header["decode_ids"] == [124894] + (prompt * 48)[:383] and len(header["input_ids"]) == 256,
            "wrong fixed token sequence")
    files = meta["files"]
    require(header["conversions"] == [] if role == "cpu" else len(header["conversions"]) == 1 and
            header["conversions"][0]["bytes"] == 1472457472 and not header["conversions"][0]["repeated"], "observer conversion")
    command = meta["commands"]["aux-" + role]
    before, after = command["before"], command["after"]
    require(before["affinity"] == after["affinity"] == AFFINITY and before["policy"] == after["policy"], "changed placement or policy")
    policy = before["policy"]
    limit = meta["thermal_limit_mc"]
    temps = [before["hotspot_mc"], after["hotspot_mc"]]
    known = None not in temps
    require(not known or max(temps) < limit, "temperature outside declared regime")
    return {"board": meta["board"]["hostname"], "cpu": header["cpu"], "target": "-".join(header[k] for k in ("arch", "os", "abi")),
            "optimize": "ReleaseFast", "threads": header["threads"], "placement": header["placement"], "affinity": before["affinity"],
            "power_policy": json.dumps(policy, sort_keys=True) if all(p["scaling_governor"] for p in policy.values()) else None,
            "thermal_regime": f"visible hotspot below {limit} mC at both endpoints" if known else None,
            "model_bytes": files["model"]["bytes"], "model_sha256": files["model"]["sha256"],
            "host_sha256": files["observer"]["sha256"], "skeleton_sha256": files["skeleton"]["sha256"],
            "input_sha256": hashlib.sha256(struct.pack("<256I", *header["input_ids"])).hexdigest(),
            "seed": header["seed"], "warmups": header["warmups"], "tokens": len(header["input_ids"]),
            "decode_tokens": len(header["decode_ids"]), "sequences": 1, "cached_tokens": 0,
            "logits": "last", "phase": "input_ids_to_fenced_logits_and_state"}


def candidate(run, meta):
    require(all(c["exit"] == 0 and not c["timed_out"] for c in meta["commands"].values()), "incomplete run")
    transport = controls(run)
    calibration = transport["calibration"]
    stock_results = stock(run)
    runs, diagnostics = [], []
    pairs = [{"id": str(i)} for i in range(1, meta["pairs"] + 1)]
    for role in ROUTES:
        name = "aux-" + role
        records = rows(run / (name + ".out"))
        header = next(records)
        log = meta["commands"][name]
        samples = []
        current = {"id": name, "role": role, "samples": samples, "settings": settings(meta, role, header),
                   "temperature_mc": log["before"]["hotspot_mc"], "calibration_id": calibration["id"] if role != "cpu" else None}
        for i, (raw, pair) in enumerate(zip(records, pairs, strict=True), 1):
            require(raw["iteration"] == i and log["before"]["at_ns"] <= raw["start"] < raw["end"] <= raw["decode_start"] <
                    raw["decode_end"] <= log["after"]["at_ns"] and raw["committed"] == 384 and
                    raw["top_token"] == stock_results[role]["top_token"], "invalid auxiliary sample")
            sample = {"id": f"{name}-{i}", "pair": pair["id"], "start": raw["start"], "end": raw["end"],
                      "wraps": 0, "dropped_events": raw["dropped_events"]}
            if role == "m14":
                profile = load(run / f"profile-{i}.json")
                report = profiles.analyze(profile, 128000, 0.95, 256)
                require(profile["conversions"] == header["conversions"], "profile conversion mismatch")
                events = profile["events"]
                sample["phases"] = timeline(raw, profile)
                diagnostics.append({"id": sample["id"], "profile": report, "activity": activity(report)})
                # Schema 1 and the analyzer retain and validate every reading.
                # The gate's single per-run HAP snapshot is the first reply.
                if "hap" not in current:
                    stats = events[0]["hmx"]["dsp"]
                    current["hap"] = {k: stats[k] for k in ("power_get_rc", "clk_freq_hz", "dcvs_enabled")}
            else:
                events = raw["events"]
            sample["route"] = route(role, raw, events)
            sample["fence"] = {"tick": raw["end"], "through": events[-1]["seq"], "status": "ok"}
            samples.append(sample)
            pair[role] = sample["id"]
            if role != "cpu":
                pair["delta_ns"] = pair.get("delta_ns", 0) + (1 if role == "m14" else -1) * (raw["end"] - raw["start"])
        runs.append(current)
    evidence = {"kind": "measured", "host_clock": HOST, "calibration": calibration, "runs": runs}
    comparison = {"kind": "measured", "basis": "paired_m14_minus_m6", "decision_metric": "fenced_wall", "pairs": pairs}
    return {"schema": "h5.2a.candidate.v1", "provenance": meta, "stock": stock_results, "diagnostics": diagnostics,
            "calibration": calibration, "transport": transport, "baseline": {"evidence": evidence, "comparison": comparison},
            "scope": {
                "baseline": "Auxiliary long-prefill boundary; matched by warm iteration, serialized by arm. All arms observe outer projection dispatch. Only m14 instruments the backend and records raw profiler clock reads. Stock medians are separate.",
                "hap": "First measured m14 reply per run; diagnostics retain the full per-sample power_values distributions.",
                "phases": "Body includes interleaved CPU stages; cpu_stages is final output norm and binding; head is the CPU projection. Independently require 95% coverage from disjoint individual stage and projection spans.",
                "calibration": "Two endpoint quantization ticks, not scheduling uncertainty. Fenced wall includes work-proof checks. Short pilots and warmups remain in calibration.out, excluded from MACs.",
                "transport": "Actual method-6 W8 kernel on deterministic operands, not model weights. Mapping IDs denote live cached rpcmem allocations, not persistent driver mappings. Driver cache time, DMA and physical traffic are unobservable.",
                "activity": "Schema 1 supplies summed software proxies, not individual DSP spans. Sync includes staging outside issue-to-drain; issue and draining sync nest within it. No hardware activity decision.",
            }}


def validate(data):
    return {"calibration": gate.validate_calibration(data["calibration"]), "transport": gate.validate_transport(data["transport"]),
            "baseline": gate.validate_baseline(**data["baseline"])}


def manifest(run):
    return [dict(artifact(path), path=path.name) for path in sorted(run.iterdir())
            if path.name not in ("manifest.json", "manifest.sha256")]


def self_test():
    # Deliberately small arithmetic witnesses; no board files or evidence.
    require(elapsed(MASK - 9, 990) == 1000, "u32 wrap")
    profile = {"total_ns": 1000, "stages": {"output_norm": 20, "batch_bind": 10},
               "events": [{"wall_ns": 900}, {"wall_ns": 60}]}
    sample = {"start": 0, "end": 1000, "ticks": [{"ns": t, "projections": n, "stage_ns": s} for t, n, s in
              [(0, 0, 0), (900, 0, 0), (901, 1, 0), (921, 1, 0), (922, 1, 20), (932, 1, 20),
               (933, 1, 30), (993, 1, 30), (1000, 2, 30)]]}
    require(timeline(sample, profile)[-1]["start"] == 933, "head boundary")
    profile["events"][1]["wall_ns"] = 71
    try:
        timeline(sample, profile)
    except ValueError as exc:
        require("overlap" in str(exc), "unexpected negative control")
    else:
        raise ValueError("accepted overlapping projections")
    print("synthetic arithmetic only: wrap, raw clock boundaries and overlap rejection")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", type=Path, help="new board capture directory")
    mode.add_argument("--replay", type=Path, help="offline revalidation; never opens the device")
    mode.add_argument("--self-test", action="store_true", help="small portable negative control; no capture")
    for key in ("model", "dsp-lib", "bench", "probe", "observer", "build-info"):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--pairs", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=300, help="per process, seconds")
    parser.add_argument("--thermal-limit-mc", type=int, default=85000, help="endpoint regime bound; does not control clocks or cooling")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.replay:
        run = args.replay
        require(digest(run / "manifest.json") == (run / "manifest.sha256").read_text().strip() and
                manifest(run) == load(run / "manifest.json"), "manifest mismatch")
        data = candidate(run, load(run / "metadata.json"))
        require(json.loads(json.dumps(data)) == load(run / "candidate.json"), "candidate disagrees with raw capture")
        report = validate(data)
    else:
        if not all((args.model, args.dsp_lib, args.bench, args.probe, args.observer)):
            parser.error("--run needs --model --dsp-lib --bench --probe --observer")
        if not 2 <= args.pairs <= 100 or args.timeout <= 0:
            parser.error("need 2..100 pairs and a positive timeout")
        run = args.run.resolve()
        run.mkdir(mode=0o700)
        meta = {"started_unix_ns": time.time_ns(), "argv": sys.argv}
        try:
            collect(args, run, meta)
            data = candidate(run, meta)
            save(run / "candidate.json", data)
            report = validate(data)
            save(run / "analysis.json", report)
        finally:
            save(run / "metadata.json", meta)
            save(run / "manifest.json", manifest(run))
            (run / "manifest.sha256").write_text(digest(run / "manifest.json") + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, StopIteration, OverflowError) as error:
        print(f"h5_timer_runner: BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1)

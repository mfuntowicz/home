#!/usr/bin/env python3
"""Capture H5.2B on Ventuno or reconstruct a capture offline with --replay.

The frozen mapping checker accepts synthetic ledgers only. The measured
record, raw status codes and unavailable fields are kept separate from that
explicitly non-promoting projection. Neither is a measured-schema approval.
"""

import argparse
import json
import sys
import time
from collections import deque
from pathlib import Path

if __package__:
    from . import h5_mapping as gate, h5_timer_runner as capture
else:
    import h5_mapping as gate
    import h5_timer_runner as capture

require = capture.require
MODEL_BYTES = 1_846_240_768
SCALAR = 0x10010100
PAGESIZE = 4096
CONTROLS = ("echo", "short_alloc", "bad_map", "bad_unmap")
DENIALS = {"short_alloc": "PartialAllocation", "bad_map": "MapFailed", "bad_unmap": "UnmapFailed"}
REQUEST_FIELDS = ("seq", "slot_generation", "weight", "activation", "name_id", "offset", "extent",
                  "m", "k", "x_offset", "y_offset", "fd")
SHAPES = [(m, k) for m, k, n in ((7680, 2048, 48), (2048, 7680, 24), (2048, 2048, 35),
                                 (6144, 2048, 13), (512, 2048, 22), (16, 2048, 11)) for _ in range(n)]
ATTENTION = range(2, 24, 2)
TENSORS = (
    [f"blk.{i}.ffn_{part}.weight" for i in range(24) for part in ("gate", "up")]
    + [f"blk.{i}.ffn_down.weight" for i in range(24)]
    + [f"blk.{i}.{part}.weight" for i in range(24)
       for part in (("attn_q", "attn_output") if i in ATTENTION else ("shortconv.out_proj",))]
    + [f"blk.{i}.shortconv.in_proj.weight" for i in range(24) if i not in ATTENTION]
    + [f"blk.{i}.attn_{part}.weight" for i in ATTENTION for part in ("k", "v")]
    + [f"blk.{i}.attn_gate.weight" for i in ATTENTION]
)


def uint(value, bits=64):
    require(type(value) is int and 0 <= value < 1 << bits, "invalid unsigned observation")
    return value


def scripts():
    return {p.name: capture.digest(p) for p in map(Path, (__file__, gate.__file__, capture.__file__,
                                                         capture.gate.__file__, capture.profiles.__file__))}


def check_provenance(meta):
    board = meta["board"]
    require(board["machine"] == "aarch64" and board["kernel"] and board["fastrpc"] and
            set(board["cpus"]) == set(map(str, capture.AFFINITY)) and
            all(cpu["CPU implementer"] == "0x41" and cpu["CPU part"] == "0xd4b" and "asimddp" in cpu["Features"].split()
                for cpu in board["cpus"].values()) and meta["scripts"] == scripts(), "unverified board, runtime or script revision")
    require(1 << 20 <= uint(meta["budget_bytes"]) <= 1536 << 20 and meta["budget_bytes"] % (1 << 20) == 0
            and uint(meta["timeout_s"]) > 0, "invalid mapping policy")
    files = meta["files"]
    require(files["model"]["sha256"] == capture.MODEL and files["model"]["bytes"] == MODEL_BYTES, "wrong Q8_0 backbone")
    build = meta["build_info"].splitlines()
    require(build[0] == "0.17.1" and any("443d69222de81c39c48b8167acb5fafb6f9affdd" in line for line in build), "wrong toolchain")
    for key, name in (("stock", "omni-bench"), ("probe", "hmx_mapping"), ("skeleton", "libhome_hmx_probe.so")):
        require(files[key]["sha256"] + "  " + name in build, f"unmatched build: {key}")
    for name, digest in meta["scripts"].items():
        require(digest + "  tools/ai/" + name in build, f"unmatched capture code: {name}")


def freq():
    return {str(i): capture.read_sensor(Path(f"/sys/devices/system/cpu/cpu{i}/cpufreq/scaling_cur_freq"))
            for i in capture.AFFINITY}


def collect(args, run, meta):
    lib = args.dsp_lib.resolve(strict=True)
    require(not set(";:").intersection(str(lib)), "need one trusted DSP_LIBRARY_PATH")
    meta.update(board=capture.board(), commands={}, dsp_lib=str(lib), scripts=scripts(),
                budget_bytes=args.budget_mib << 20, timeout_s=args.timeout, files={},
                build_info=(args.build_info or args.probe.parent / "h5-mapping-build.txt").read_text())
    originals = {}
    for name, path in {"probe": args.probe, "skeleton": lib / "libhome_hmx_probe.so", "model": args.model,
                       "stock": args.bench or args.probe.parent / "omni-bench"}.items():
        path = path.resolve(strict=True)
        originals[path] = path.stat()
        meta["files"][name] = capture.artifact(path)
    check_provenance(meta)
    skip_inventory = False
    for mode in ("projection", "inventory", *CONTROLS):
        if mode == "inventory" and skip_inventory:
            continue
        before = freq()
        try:
            capture.execute(run, meta, mode, [meta["files"]["probe"]["path"], mode, meta["budget_bytes"]], args.timeout)
        except ValueError as exc:
            # A failed map is not proof of an aperture size. Preserve partial
            # logs without converting an unexpected denial to a valid trial.
            meta["blocked"] = {"mode": mode, "reason": str(exc), "driver_capacity_bytes": None}
            raise ValueError(f"{exc}; forced route stopped, driver capacity unknown; no method-6 retry") from exc
        finally:
            if mode in meta["commands"]:
                meta["commands"][mode].update(before_khz=before, after_khz=freq())
        if mode in ("projection", "inventory"):
            prior, outcome = deque(capture.rows(run / (mode + ".out")), maxlen=2)
            require(outcome["event"] == "outcome", "missing disposition")
            failure = outcome["data"]["failure"]
            meta["commands"][mode].update(failure=failure, missing_export=prior["event"] == "unsupported")
            if failure == "MappingUnsupported":
                break
            skip_inventory = failure == "InsufficientCapacity"
    for path, prior in originals.items():
        current = path.stat()
        require((prior.st_ino, prior.st_size, prior.st_mtime_ns) == (current.st_ino, current.st_size, current.st_mtime_ns),
                f"changed during capture: {path.name}")


class Trace:
    """Consume the complete ordered transport log, including setup and teardown."""

    def __init__(self, run, meta, mode):
        self.mode = mode
        cmd = meta["commands"][mode]
        require((run / (mode + ".err")).is_file(), "missing stderr")
        self.budget = meta["budget_bytes"]
        require(cmd["exit"] == 0 and not cmd["timed_out"] and cmd["timeout_s"] == meta["timeout_s"] and
                cmd["argv"] == ["taskset", "-c", "0-3", meta["files"]["probe"]["path"], mode, str(self.budget)] and
                cmd["env"]["DSP_LIBRARY_PATH"] == meta["dsp_lib"] and
                cmd["env"]["HOME_LFM3_BACKBONE"] == meta["files"]["model"]["path"] and
                cmd["before"]["affinity"] == cmd["after"]["affinity"] == capture.AFFINITY, "command/placement mismatch")
        self.last = cmd["before"]["at_ns"]
        self.until = cmd["after"]["at_ns"]
        self.rows = iter(capture.rows(run / (mode + ".out")))
        self.index = self.mapped = 0
        self.alloc = []
        self.maps = []
        self.events = []
        self.raw_sync = []
        self.pss = []
        self.rss = []
        self.pages = None
        self.rejected = []
        self.header = h = self.take("open")
        self.generation = uint(h["generation"])
        self.clock(self.generation)
        require(h["schema"] == "h5.2b.raw.v1" and h["mode"] == mode and h["domain"] == 3 and h["budget"] == self.budget
                and h["page"] == PAGESIZE and h["max_maps"] == 8 and h["segment_limit"] == 256 << 20, "invalid session")

    def clock(self, value):
        require(self.last <= uint(value) <= self.until, "nonmonotonic or out-of-run observation")
        self.last = value
        return value

    def take(self, kind):
        row = next(self.rows)
        require(row.keys() == {"index", "event", "data"} and uint(row["index"]) == self.index and
                row["event"] == kind and isinstance(row["data"], dict), f"{self.mode} #{self.index}: expected {kind}")
        self.index += 1
        return row["data"]

    def phase(self, name):
        row = self.take(name)
        self.pss.append(row["pss_bytes"])
        self.rss.append(row["rss_high_water_bytes"])
        return self.clock(row["at_ns"])

    def rpc(self, op, *, status=0, **fields):
        r = self.take("rpc")
        self.clock(r["submit"])
        self.clock(r["returned"])
        q, p = r["request"], r["reply"]
        expected = dict.fromkeys(REQUEST_FIELDS, 0)
        expected.update(version=1, generation=self.generation, op=op)
        expected.update(fields)
        require(q == expected and all(type(v) is int for v in q.values()), "wrong command/binding")
        require(r["scalar"] == SCALAR and r["input_bytes"] == [64] and r["reply_bytes"] == 160 and
                r["rc"] == 0 and p["input_bytes"] == 64 and p["arch"] == 75 and p["status"] == status and
                all(uint(p[k]) == q[k] for k in ("version", "op", "generation", "seq", "slot_generation", "weight", "activation")),
                "unverified method, payload, device or completion")
        if op == 2:
            self.mapped += 1
        elif op == 6:
            self.mapped = 0
        require(p["mapped"] == self.mapped, "map count changed during dispatch")
        return r

    def sync(self, ident, flags):
        row = self.take("dma_buf_sync")
        require(row["id"] == ident and row["flags"] == flags and row["rc"] == 0 and
                row["bytes"] == self.alloc[ident - 1]["granted"], "failed or incomplete CPU cache handoff")
        uint(row["ns"])
        self.raw_sync.append(row)

    def readonly(self, ident):
        require(self.take("readonly") == {"id": ident, "rc": 0}, "weight not read-only")

    def allocate(self, arena, size):
        ident = len(self.alloc) + 1
        a = self.take("allocate")
        short = self.mode == "short_alloc" and ident == 2
        require(a["id"] == ident and a["arena"] == arena and a["requested"] == size and
                a["granted"] == (size - PAGESIZE if short else size) and uint(a["fd"], 31) not in
                [prior["fd"] for prior in self.alloc], "invalid allocation")
        self.alloc.append(a)
        self.events.append(dict(op="allocate", id=ident, arena=arena, requested=size, granted=a["granted"]))
        if short:
            return
        raw = self.take("map")
        invalid = self.mode == "bad_map" and ident == 2
        require(raw["id"] == ident and raw["fd"] == (-1 if invalid else a["fd"]) and raw["flags"] == 3 and
                type(raw["rc"]) is int and (raw["rc"] != 0) == invalid, "invalid map disposition")
        self.events.append(dict(op="map", id=ident, handle=None if invalid else ident, rc=raw["rc"]))
        if invalid:
            return
        r = self.rpc(2, **{arena: ident}, extent=size, fd=a["fd"])
        if arena == "activation":
            self.pages = r["reply"]["relative_pages"]
            require(len(self.pages) == 8 and min(self.pages[:ident]) == 0 and not any(self.pages[ident:]), "invalid page offsets")
        self.maps.append(dict(arena=arena, handle=ident, generation=self.generation, capacity=size, alignment=128,
                              rights="r" if arena == "weight" else "rw", owner="session", cache_policy="explicit",
                              domain="shared_ddr", iova=None, map_rc=raw["rc"], map_ns=uint(raw["ns"]) + r["returned"] - r["submit"]))

    def close(self, failure, started=True):
        if started:
            self.rpc(6)
        retained = 0
        for a in reversed(self.alloc):
            ident = a["id"]
            if ident <= len(self.maps):
                u = self.take("unmap")
                invalid = self.mode == "bad_unmap" and ident == 2
                fd_ok = (uint(u["fd"], 31) not in [r["fd"] for r in self.alloc]) if invalid else u["fd"] == a["fd"]
                require(u["id"] == ident and fd_ok and type(u["rc"]) is int and
                        (u["rc"] != 0) == invalid, "invalid unmap disposition")
                self.events.append(dict(op="unmap", id=ident, rc=u["rc"]))
                self.maps[ident - 1]["unmap_rc"] = u["rc"]
                if invalid:
                    retained += a["granted"]
                    continue
            require(self.take("release") == {"id": ident}, "wrong release order")
            self.events.append(dict(op="release", id=ident))
        require(self.take("close") == {"rc": 0, "quarantined_bytes": retained}, "unconfirmed close")
        require(self.take("outcome") == {"failure": failure} and next(self.rows, None) is None, "wrong or truncated outcome")


def word(value):
    return uint(value, 32).to_bytes(4, "little").hex()


def ownership(t):
    t.rpc(1, extent=t.budget)
    t.allocate("weight", PAGESIZE)
    t.sync(1, 3)
    t.sync(1, 7)
    t.readonly(1)
    require(t.rpc(3, weight=1, extent=PAGESIZE)["reply"]["samples"] == 0x84930217, "wrong echo weight")
    t.events.append(dict(op="seal", id=1))
    t.allocate("activation", PAGESIZE * (2 if t.mode == "short_alloc" else 1))
    if len(t.maps) == 2:
        for seq, expected in enumerate((0x77553311, 0x88664422)):
            t.sync(2, 3)
            produce = t.take("produce")
            require(produce == {"seq": seq, "value": expected}, "wrong echo challenge")
            t.events.append(dict(op="produce", id=2, slot_generation=seq + 1, value=word(produce["value"])))
            t.sync(2, 7)
            t.events.append(dict(op="publish"))
            fields = dict(weight=1, activation=2, seq=seq, slot_generation=seq + 1, x_offset=128, y_offset=256)
            if seq:
                for stale in ({"generation": t.generation - 1}, {"slot_generation": seq}):
                    t.rejected.append(t.rpc(5, status=4, **(fields | stale)))
                t.sync(2, 1)
                require(t.take("stale_guard") == {"seq": seq, "observed": expected ^ 0xffffffff}, "stale command wrote output")
                t.sync(2, 5)
            r = t.rpc(5, **fields)
            q, p = r["request"], r["reply"]
            t.events.append(dict(op="submit", generation=q["generation"], seq=q["seq"], slot_generation=q["slot_generation"],
                                 weight=q["weight"], activation=q["activation"], observed=word(p["input_word"])))
            t.events.append(dict(op="complete", generation=p["generation"], seq=p["seq"], slot_generation=p["slot_generation"],
                                 activation=p["activation"], rc=p["status"]))
            t.sync(2, 1)
            t.events.append(dict(op="acquire"))
            consumed = t.take("consume")
            require(consumed["seq"] == seq and p["output_word"] == consumed["observed"] == expected, "bad echo")
            t.events.append(dict(op="consume", observed=word(consumed["observed"])))
            t.sync(2, 5)
    reason = DENIALS.get(t.mode)
    t.close(reason)
    return dict(generation=t.generation, requested="mapped", events=t.events,
                outcome=dict(status="failed" if reason else "ok", route=None if reason else "mapped", reason=reason))


def activation(role, address, width, mapping, generation):
    return dict(role=role, mapping=mapping, generation=generation, offset=address, extent=width * 1024,
                rights="w" if role == "result" else "r", dtype="fp32", rank=2, shape=[256, width],
                strides=[width * 4, 4], scale_group=0, scale_offset=0)


def scratch(p, stride, k):
    # Derived occupied VTCM reservation from prefill_panels' actual bias
    # alignment, W8 slot geometry and one confirmed panel of four X packs.
    require(p["panels"] == 1 and p["x_packs"] == 4 and uint(p["bias_skip"]) < 2048, "wrong scratch geometry")
    fixed = 2048 + 4 * 2048 * 4 + ((stride + 2047) & ~2047)
    slot = ((k + 2047) // 2048) * 8192
    sx = (k // 32) * 2048 + 2048
    peak = p["bias_skip"] + fixed + 4 * slot + p["x_packs"] * sx
    require(peak <= uint(p["grant"]) <= 8 << 20, "scratch beyond actual grant")
    return peak


def cache(size, us):
    return {"bytes": size, "ns": uint(us, 32) * 1000}


def trial(t, failure, missing_export):
    pilot = t.mode == "projection"
    shapes = SHAPES[:1] if pilot else SHAPES
    h = t.header
    session = dict(generation=t.generation, device_id=75, address_bits=32, page_bytes=h["page"], max_mappings=h["max_maps"],
                   max_map_bytes=h["segment_limit"], iova_bytes=None, mapped_budget_bytes=t.budget, control_bytes=64,
                   persistent=failure != "MappingUnsupported")
    record = dict(scope=t.mode, session=session, mappings=t.maps, weights=[], calls=[],
                  route=dict(requested="mapped", selected=None, reported=None, status="unsupported", reason=failure))
    if missing_export:
        missing = t.take("unsupported")["missing"]
        require(failure == "MappingUnsupported" and missing in
                ("rpcmem_alloc2", "rpcmem_free", "rpcmem_to_fd", "fastrpc_mmap", "fastrpc_munmap") and
                t.take("outcome") == {"failure": failure} and next(t.rows, None) is None, "invalid capability denial")
        session["device_id"] = None  # No dispatch reached an executing device.
        return record, {"missing_export": missing, "executing_device_id": None}
    model = t.take("model")
    caps = model["capacities"]
    require(model["sha256"] == capture.MODEL and model["bytes"] == MODEL_BYTES and model["count"] == len(shapes) and
            2 <= len(caps) <= 8 and sum(caps) == model["mapped_bytes"], "incorrect trial model")
    start = t.phase("cold_start")
    unsupported = failure == "MappingUnsupported"
    t.rpc(1, status=2 if unsupported else 0, name_id=len(shapes), extent=t.budget)
    detail = dict(model=model, pss_samples=t.pss, rss_high_water_samples=t.rss, pack=[], clocks=[], dma_buf_sync=t.raw_sync)
    detail["project_rpc_ns"] = []
    if failure:
        require(unsupported or (failure == "InsufficientCapacity" and sum(caps) > t.budget), "unsupported preflight reason")
        t.close(failure, started=not unsupported)
        return record, detail
    require(sum(caps) <= t.budget, "mapping policy exceeded")
    io = len(caps) - 1
    for i, size in enumerate(caps):
        t.allocate("activation" if i == io else "weight", size)
    for mapping, pages in zip(t.maps, t.pages):
        mapping["dsp_relative_bytes"] = uint(pages, 20) * PAGESIZE
    weights = record["weights"]
    require(caps[io] == (max(k for _, k in shapes) + max(m for m, _ in shapes)) * 1024 + PAGESIZE,
            "wrong activation guard capacity")
    for segment in range(io):
        t.sync(segment + 1, 3)
        group, used = [], 0
        while len(weights) + len(group) < len(shapes):
            idx = len(weights) + len(group)
            m, k = shapes[idx]
            stride = k * 32 + ((k + 2047) // 2048) * 256
            extent = ((m + 31) // 32) * stride
            if used + extent > caps[segment]:
                break
            row = t.take("pack")
            require(row["mapping"] == segment and row["offset"] == used and row["extent"] == extent and
                    row["key"]["name_id"] == idx + 1 and row["tensor"] == TENSORS[idx],
                    "bad GGUF tensor/pack order")
            detail["pack"].append(dict(name_id=idx + 1, tensor=row["tensor"], pack_and_oracle_ns=uint(row["ns"])))
            view = dict(name_id=idx + 1, role="weight", mapping=segment, generation=t.generation, offset=used,
                        extent=extent, rights="r", dtype="w8", rank=2, shape=[m, k], strides=[stride, 1024],
                        scale_group=2048, scale_offset=k * 32)
            group.append((view, row))
            used += extent
        require(group and caps[segment] - used < PAGESIZE, "empty or unaccounted segment")
        t.sync(segment + 1, 7)
        t.readonly(segment + 1)
        for v, row in group:
            m, k = v["shape"]
            p = t.rpc(3, weight=segment + 1, name_id=v["name_id"], offset=v["offset"], extent=v["extent"], m=m, k=k)["reply"]
            boundaries = [0, k * 32 - 1, k * 32, v["extent"] - 1]
            samples = [dict(offset=b, packed=a, registered=d, after_reuse=None)
                       for b, a, d in zip(boundaries, bytes.fromhex(word(row["samples"])), bytes.fromhex(word(p["samples"])), strict=True)]
            weights.append(dict(view=v, key=row["key"], publish=cache(v["extent"], p["cache_w_us"]), samples=samples, copies=[]))
    require(len(weights) == len(shapes), "missing weight")
    cold_end = t.phase("cold_end")
    ready = t.phase("warm_start")
    grant = peak = 0
    y_offset = 384 + max(k for _, k in shapes) * 1024
    for seq in range(2 * len(weights)):
        weight = weights[seq % len(weights)]
        v = weight["view"]
        m, k = v["shape"]
        t.sync(io + 1, 3)
        t.sync(io + 1, 7)
        r = t.rpc(4, weight=v["mapping"] + 1, activation=io + 1, seq=seq, slot_generation=seq + 1, name_id=v["name_id"],
                  offset=v["offset"], extent=v["extent"], m=m, k=k, x_offset=128, y_offset=y_offset)
        q, p = r["request"], r["reply"]
        require(p["kernel"] == 0x31494d48 and p["reused"] == int(seq != 0) and p["kernel_status"] == p["lock_rc"] ==
                p["unlock_rc"] == 0 and p["checked"] == 256 * m and p["cache_w_us"] == 0, "unverified HMI1 execution")
        require(not grant or p["grant"] == grant, "VTCM grant changed")
        grant = p["grant"]
        peak = max(peak, scratch(p, v["strides"][0], k))
        detail["clocks"].append(dict(power_get_rc=p["power_rc"], hz=p["clock_hz"] if not p["power_rc"] else None,
                                     dcvs=p["dcvs"] if not p["power_rc"] else None))
        t.sync(io + 1, 1)
        t.sync(io + 1, 5)
        checked = t.take("checked")
        require(checked == dict(seq=seq, input_word=p["input_word"], output_word=p["output_word"], words=256 * m, guards=4)
                and p["input_word"] == (0xc2fe0000 if seq & 1 else 0x42fe0000), "stale input/output or missing host comparison")
        for item, observed in zip(weight["samples"], bytes.fromhex(word(p["samples"])), strict=True):
            require(observed == item["packed"], "changed W on warm sweep")
            if seq >= len(weights):
                item["after_reuse"] = observed
        x = activation("input", q["x_offset"], k, io, t.generation)
        y = activation("result", q["y_offset"], m, io, t.generation)
        record["calls"].append(dict(seq=seq, name_id=q["name_id"], input=x, result=y, copies=[],
            weight=dict(handle=q["weight"], generation=q["generation"], offset=q["offset"], extent=q["extent"]),
            staged_w_bytes=p["staged_w_bytes"], cache=dict(w=cache(0, p["cache_w_us"]), x=cache(x["extent"], p["cache_x_us"]),
                                                         y=cache(y["extent"], p["cache_y_us"])),
            stub=dict(input_bytes=r["input_bytes"], device_id=p["arch"], route="mapped", completed_seq=p["seq"], rc=r["rc"])))
        detail["project_rpc_ns"].append(r["returned"] - r["submit"])
    done = t.phase("warm_end")
    decode = t.take("decode")
    require(decode["source"] == model["source"] and decode["oracle_bytes"] == sum(m * 8 for m, _ in shapes), "lost Q8 source")
    detail["oracle_bytes"] = decode["oracle_bytes"]
    t.close(None)
    record.update(cold=dict(start=start, end=cold_end, mode="direct"), warm=dict(start=ready, end=done, maps=[]),
                  maximum_sampled_pss_bytes=max(t.pss) if all(t.pss) else None, peak_pss_bytes=None,
                  vtcm_granted_bytes=grant, derived_vtcm_reservation_bytes=peak, vtcm_scratch_peak_bytes=None,
                  cpu_decode=dict(source="original_q8_0", readable=True, retained_packed_bytes=0))
    record["route"].update(selected="mapped", reported="mapped", status="ok")
    return record, detail


def portable_projection(mapping, controls):
    # The synthetic model has one aggregate aperture and accepts errno-like
    # controls. These substitutions MUST NOT escape into the measured record.
    projected = dict(mapping, kind="synthetic", trials=[])
    for t in mapping["trials"]:
        session = t["session"].copy()
        session["iova_bytes"] = session.pop("mapped_budget_bytes")
        if session["device_id"] is None:
            session["device_id"] = 75  # Synthetic target, not a measured reply.
        maps = [m.copy() for m in t["mappings"]]
        for m in maps:
            m["iova"] = m.pop("dsp_relative_bytes")
        trial = dict(t, session=session, mappings=maps)
        if trial["route"]["status"] == "ok":
            trial["peak_pss_bytes"] = trial.pop("maximum_sampled_pss_bytes")
            trial["vtcm_scratch_peak_bytes"] = trial.pop("derived_vtcm_reservation_bytes")
        projected["trials"].append(trial)
    normalized = {}
    for mode, record in controls.items():
        events = [dict(e, rc=-5) if e.get("rc") else e for e in record["events"]]
        normalized[mode] = dict(record, events=events)
    return {"kind": "synthetic", "promoted": False, "mapping": projected, "ownership": normalized,
            "scope": ("Offline arithmetic/state-machine projection only. The synthetic v75 address space uses relative "
                      "DSP page displacements and the session budget, NOT kernel IOVAs. Peak inputs use sampled PSS "
                      "and derived VTCM reservation, not continuous high-water measurements. Injected descriptor errors "
                      "normalize to -5. No measured-schema gate or promotion.")}


def candidate(run, meta):
    check_provenance(meta)
    mapping = dict(kind="measured", promoted=False, model_sha256=capture.MODEL, model_bytes=MODEL_BYTES,
                   packing_revision=1, transform=0, tokens=256, clock=dict(source="CLOCK_MONOTONIC", unit="ns"),
                   driver_dma_bytes=None, physical_dram_bytes=None, dropped_events=0, trials=[])
    diagnostics, controls = {}, {}
    skip_inventory = False
    previous_exit = 0
    for mode in ("projection", "inventory", *CONTROLS):
        if mode == "inventory" and skip_inventory:
            continue
        t = Trace(run, meta, mode)
        require(previous_exit < t.generation, "reused generation or overlapping commands")
        previous_exit = t.until
        if mode in CONTROLS:
            controls[mode] = ownership(t)
            diagnostics[mode] = dict(stale_denials=t.rejected, dma_buf_sync=t.raw_sync)
        else:
            command = meta["commands"][mode]
            failure = command["failure"]
            record, diagnostics[mode] = trial(t, failure, command["missing_export"])
            mapping["trials"].append(record)
            skip_inventory = failure == "InsufficientCapacity"
            if failure == "MappingUnsupported":
                break
    require(meta["commands"].keys() == diagnostics.keys(), "missing or unexpected command")
    summary = {}
    for item in mapping["trials"]:
        scope, route = item["scope"], item["route"]
        if route["status"] != "ok":
            summary[scope] = {"route": route}
            continue
        detail = diagnostics[scope]
        weights, calls = item["weights"], item["calls"]
        cold_sync, warm_sync = [], []
        for event in detail["dma_buf_sync"]:
            (warm_sync if event["id"] == len(item["mappings"]) else cold_sync).append(event["ns"])
        summary[scope] = dict(route=route, tensors=len(weights), mapped_segments=len(item["mappings"]),
            mapped_bytes=sum(m["capacity"] for m in item["mappings"]), packed_w_bytes=sum(w["view"]["extent"] for w in weights),
            cold_ns=item["cold"]["end"] - item["cold"]["start"], map_and_bind_ns=sum(m["map_ns"] for m in item["mappings"]),
            pack_and_oracle_ns=sum(p["pack_and_oracle_ns"] for p in detail["pack"]), cold_host_sync_ns=sum(cold_sync),
            cold_dsp_invalidate_ns=sum(w["publish"]["ns"] for w in weights), cold_packed_w_copy_bytes=0,
            warm_calls=len(calls), warm_ns=item["warm"]["end"] - item["warm"]["start"],
            warm_rpc_ns=sum(detail["project_rpc_ns"]), warm_application_packed_w_copy_bytes=0,
            warm_stub_input_bytes=sum(sum(c["stub"]["input_bytes"]) for c in calls),
            warm_host_sync_ns=sum(warm_sync), warm_dsp_cache_ns=sum(d["ns"] for c in calls for d in c["cache"].values()),
            warm_logical_w_staging_bytes=sum(c["staged_w_bytes"] for c in calls),
            vtcm_granted_bytes=item["vtcm_granted_bytes"], derived_vtcm_reservation_bytes=item["derived_vtcm_reservation_bytes"],
            maximum_sampled_pss_bytes=item["maximum_sampled_pss_bytes"], rss_high_water_bytes=detail["rss_high_water_samples"][-1],
            continuous_peak_pss_bytes=None, kernel_smmu_iovas=None, driver_capacity_bytes=None, physical_dram_bytes=None)
    return {"schema": "h5.2b.candidate.v1", "kind": "measured", "promoted": False, "provenance": meta,
            "measured_summary": summary,
            "mapping": mapping, "ownership": controls, "diagnostics": diagnostics,
            "portable_projection": portable_projection(mapping, controls),
            "limitations": {
                "gate": "BLOCKED: measured-schema tests and checker revision required. h5_mapping.py only validates a synthetic projection.",
                "work": "Actual pinned GGUF body weights, deterministic alternating +/-127 activation rows and full packed-oracle comparison. Diagnostic projections, not a backbone run or decode parity.",
                "memory": "Page differences are relative to the lowest live HAP mapping. Kernel SMMU IOVAs and driver maximum capacity are unavailable. Limits are application policy. PSS is the maximum of four smaps_rollup samples, not a continuous peak. VTCM reservation derived from prefill_panels geometry and measured alignment, panel count and actual grant.",
                "copies": "Application packed-W copies are absent by construction (direct pack, sealed read-only pages, no copy step); no inference about driver internals. Replay rejects extra maps, packs, RPC arguments or trace events.",
                "timing": "Monotonic host intervals include checks and logging. map_ns covers driver map plus DSP bind RPC. Cache ranges are explicit DSP operations timed in HAP microseconds, converted to ns; host whole-FD DMA_BUF_IOCTL_SYNC calls are separate. No claim about hidden DMA, coherence or physical bandwidth.",
                "ownership": "Negative map fd, open but unregistered unmap fd and deliberately short real allocation controls are injected at the host boundary, not spontaneous driver outages. Quarantine is recorded before process exit, not a confirmed device reset.",
                "fallback": "Forced mode never retries. Insufficient capacity leaves the unchanged stock omni-bench --hmx-q8 method-6 route available separately; no fallback is counted as execution.",
                "unavailable": "No licensed SDK is linked. Firmware files, policy, temperature, fans and DSP clock queries not accessible on this board are null.",
            }}


def validate(data):
    projection = data["portable_projection"]
    return {"measured_schema": data["limitations"]["gate"], "promoted": False,
            "measured_summary": data["measured_summary"],
            "portable_projection": {"mapping": gate.validate_mapping(projection["mapping"]),
                                    "ownership": {k: gate.validate_ownership(v) for k, v in projection["ownership"].items()}}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", type=Path, help="new board capture directory")
    mode.add_argument("--replay", type=Path, help="offline reconstruction; never opens the DSP")
    for key in ("model", "probe", "dsp-lib", "bench", "build-info"):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--timeout", type=int, default=180, help="deadline per process in seconds")
    parser.add_argument("--budget-mib", type=int, default=1536, help="aggregate mapping policy; e.g. 128 for an inventory capacity denial")
    args = parser.parse_args()
    if args.replay:
        run = args.replay
        require(capture.digest(run / "manifest.json") == (run / "manifest.sha256").read_text().strip() and
                capture.manifest(run) == capture.load(run / "manifest.json"), "capture manifest mismatch")
        meta = capture.load(run / "metadata.json")
        if "blocked" in meta:
            check_provenance(meta)
            mode = meta["blocked"]["mode"]
            command = meta["commands"][mode]
            require(command["timed_out"] or command["exit"] != 0, "inconsistent blocked disposition")
            raise ValueError(f"{mode}: {meta['blocked']['reason']}; driver capacity unknown, no fallback")
        data = candidate(run, meta)
        require(data == capture.load(run / "candidate.json"), "candidate disagrees with raw capture")
        report = validate(data)
        require(report == capture.load(run / "analysis.json"), "analysis disagrees with replay")
    else:
        if not (args.model and args.probe and args.dsp_lib and 1 <= args.budget_mib <= 1536 and args.timeout > 0):
            parser.error("--run requires --model --probe --dsp-lib, 1..1536 MiB and a positive timeout")
        run = args.run.resolve()
        run.mkdir(mode=0o700)
        meta = {"started_unix_ns": time.time_ns(), "argv": sys.argv}
        try:
            collect(args, run, meta)
            data = candidate(run, meta)
            capture.save(run / "candidate.json", data)
            report = validate(data)
            capture.save(run / "analysis.json", report)
        finally:
            capture.save(run / "metadata.json", meta)
            capture.save(run / "manifest.json", capture.manifest(run))
            (run / "manifest.sha256").write_text(capture.digest(run / "manifest.json") + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, StopIteration, OverflowError) as error:
        print(f"h5_mapping_runner: BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1)

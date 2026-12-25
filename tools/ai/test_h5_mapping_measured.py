#!/usr/bin/env python3
"""H5.2B measured RED: python3 -B tools/ai/test_h5_mapping_measured.py -v

validate_measured_candidate(dict) and validate_measured_capture(Path) return
analysis.json records. PASS means structural/accounting validation only. Neither
API authenticates hardware, reads the model, runs a command or promotes a route.

The fixture supplies independent expected totals. Expand synthetic observations
into the v1 ledgers AND raw transport without calling the runner or checker.
Reject the measured fault before comparing the synthetic projection; validate a
sealed capture's provenance and candidate before raw replay and analysis. Exact
ValueError strings distinguish those failures. An old BLOCKED report is not a
successful replay, even when the synthetic arithmetic passes.
"""

import hashlib
import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

if __package__:
    from . import test_h5_mapping as synthetic
else:
    import test_h5_mapping as synthetic


HERE = Path(__file__).resolve().parent
CASES = synthetic.fixture("measured_cases.json")
MODEL = synthetic.BASELINE["settings"]
MODES = ("projection", "inventory", "echo", "short_alloc", "bad_map", "bad_unmap")
SCRIPTS = ("h5_mapping_runner.py", "h5_mapping.py", "h5_timer_runner.py", "h5_timer_gate.py", "h5_profile_analyze.py")
MISSING = "unsupported: measured schema validator missing"


def checker(api):
    if not (HERE / "h5_mapping.py").is_file():
        return None
    if __package__:
        from . import h5_mapping
    else:
        import h5_mapping
    return getattr(h5_mapping, api, None)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def provenance(budget):
    # Bind local capture code, never local or board binaries. The pinned model
    # identity describes the workload; other artifact identities are invented.
    root = "/synthetic/h5"

    def artifact(name):
        return dict(path=f"{root}/{name}", bytes=4096, sha256=digest(f"fixture:{name}".encode()))

    names = {"probe": "hmx_mapping", "skeleton": "libhome_hmx_probe.so", "stock": "omni-bench"}
    files = {key: artifact(name) for key, name in names.items()}
    files["model"] = dict(path=f"{root}/LFM3-Omni-2B-Q8_0.gguf", bytes=MODEL["model_bytes"], sha256=MODEL["model_sha256"])
    scripts = {name: digest((HERE / name).read_bytes()) for name in SCRIPTS}
    build = ["0.17.1", "clang version 24.0.0git (443d69222de81c39c48b8167acb5fafb6f9affdd)",
             "aarch64-linux-gnu cortex_a78c ReleaseFast / hexagonv75 +hvx128 +hmx HOME_HMX_MAPPING"]
    build.extend(f"{sha}  tools/ai/{name}" for name, sha in scripts.items())
    build.extend(f"{files[key]['sha256']}  {name}" for key, name in names.items())
    cpu = {"CPU implementer": "0x41", "CPU part": "0xd4b", "Features": "fp asimd asimddp"}
    board = dict(hostname="synthetic-v75", machine="aarch64", kernel="fixture-kernel", model="synthetic-a78c",
                 cpus={str(i): cpu for i in range(4)}, fastrpc=artifact("libcdsprpc.so.1.0.0"),
                 cdsp_images=None, sdk=None, host_clock_resolution_ns=1.0)
    argv = [f"{root}/h5_mapping_runner.py", "--run", f"{root}/capture", "--model", files["model"]["path"],
            "--probe", files["probe"]["path"], "--dsp-lib", root, "--bench", files["stock"]["path"],
            "--build-info", f"{root}/h5-mapping-build.txt", "--budget-mib", str(budget >> 20)]
    return dict(started_unix_ns=1_700_000_000_000_000_000, argv=argv, files=files, scripts=scripts,
                board=board, build_info="\n".join(build) + "\n", dsp_lib=root, timeout_s=180, budget_bytes=budget, commands={})


def command(meta, mode, generation):
    def snapshot(at):
        return dict(affinity=[0, 1, 2, 3], at_ns=at, policy=None, hotspot_mc=None, fans=None, temperatures_mc=None)

    argv = ["taskset", "-c", "0-3", meta["files"]["probe"]["path"], mode, str(meta["budget_bytes"])]
    env = dict(DSP_LIBRARY_PATH=meta["dsp_lib"], HOME_LFM3_BACKBONE=meta["files"]["model"]["path"],
               HOME_LFM3_MMPROJ=None, HOME_LFM3_TOKENIZER=None, LD_LIBRARY_PATH=None)
    freq = dict.fromkeys(meta["board"]["cpus"])
    return dict(argv=argv, env=env, exit=0, timed_out=False, timeout_s=180, before_khz=freq, after_khz=freq,
                before=snapshot(generation - 1000), after=snapshot(generation + 900_000_000))


class Wire:
    """Write synthetic JSONL events in probe order, including unprojected observations."""

    def __init__(self, mode, generation, budget):
        self.mode, self.generation, self.budget = mode, generation, budget
        self.rows, self.sizes, self.syncs = [], [], []
        self.now = generation
        self.emit("open", schema="h5.2b.raw.v1", mode=mode, generation=generation, budget=budget,
                  page=4096, max_maps=8, segment_limit=268435456, domain=3)

    def emit(self, event, **data):
        self.rows.append(dict(index=len(self.rows), event=event, data=data))
        self.now += data.get("ns", 0)

    def rpc(self, op, reply=None, **fields):
        request = dict(version=1, op=op, generation=self.generation, seq=0, slot_generation=0, weight=0, activation=0,
                       name_id=0, offset=0, extent=0, m=0, k=0, x_offset=0, y_offset=0, fd=0)
        request.update(fields)
        result = {k: request[k] for k in ("version", "op", "generation", "seq", "slot_generation", "weight", "activation")}
        result.update(status=0, arch=75, input_bytes=64, mapped=0 if op == 6 else len(self.sizes), relative_pages=[0] * 8,
                      samples=0, input_word=0, output_word=0, kernel=0, checked=0, staged_w_bytes=0, grant=0, bias_skip=0,
                      panels=0, x_packs=0, kernel_status=0, reused=0, lock_rc=0, unlock_rc=0, power_rc=0, clock_hz=0,
                      dcvs=0, cache_w_us=0, cache_x_us=0, cache_y_us=0)
        if reply:
            result.update(reply)
        start = self.now
        self.now += 1_000_000 if op == 4 else 20_000
        self.emit("rpc", scalar=0x10010100, input_bytes=[64], reply_bytes=160, request=request, reply=result,
                  rc=0, submit=start, returned=self.now)
        return self.rows[-1]["data"]

    def allocate(self, arena, size):
        ident = len(self.sizes) + 1
        fd = 10 + ident
        short = self.mode == "short_alloc" and ident == 2
        bad = self.mode == "bad_map" and ident == 2
        self.emit("allocate", id=ident, arena=arena, requested=size, granted=size - 4096 if short else size, fd=fd, ns=10000)
        self.sizes.append(size)
        if short:
            return
        self.emit("map", id=ident, fd=-1 if bad else fd, flags=3, rc=14 if bad else 0, ns=10000)
        if not bad:
            pages = [0] * 8
            if arena == "activation":
                for i in range(1, ident):
                    pages[i] = pages[i - 1] + self.sizes[i - 1] // 4096
            self.rpc(2, {"relative_pages": pages}, **{arena: ident}, extent=size, fd=fd)

    def sync(self, ident, flags):
        self.emit("dma_buf_sync", id=ident, flags=flags, rc=0, bytes=self.sizes[ident - 1], ns=1000)
        self.syncs.append(self.rows[-1]["data"])

    def close(self, reason):
        self.rpc(6)
        for ident in range(len(self.sizes), 0, -1):
            if ident == 2 and self.mode == "bad_unmap":
                self.emit("unmap", id=ident, fd=14, rc=72, ns=10000)
                continue
            if ident != 2 or self.mode not in ("short_alloc", "bad_map"):
                self.emit("unmap", id=ident, fd=10 + ident, rc=0, ns=10000)
            self.emit("release", id=ident)
        self.emit("close", rc=0, quarantined_bytes=4096 if self.mode == "bad_unmap" else 0)
        self.emit("outcome", failure=reason)


def tensor_names():
    attention = range(2, 24, 2)
    for layer in range(24):
        yield f"blk.{layer}.ffn_gate.weight"
        yield f"blk.{layer}.ffn_up.weight"
    for layer in range(24):
        yield f"blk.{layer}.ffn_down.weight"
    for layer in range(24):
        if layer in attention:
            yield f"blk.{layer}.attn_q.weight"
            yield f"blk.{layer}.attn_output.weight"
        else:
            yield f"blk.{layer}.shortconv.out_proj.weight"
    for layer in range(24):
        if layer not in attention:
            yield f"blk.{layer}.shortconv.in_proj.weight"
    for layer in attention:
        yield f"blk.{layer}.attn_k.weight"
        yield f"blk.{layer}.attn_v.weight"
    for layer in attention:
        yield f"blk.{layer}.attn_gate.weight"


def sample_word(weight):
    return int.from_bytes(bytes(s["packed"] for s in weight["samples"]), "little")


def trial(wire, denied):
    spec = CASES[wire.mode]
    generation = wire.generation
    caps = spec["capacities"]
    io = len(caps) - 1
    count = spec["cuts"][-1]
    model = dict(sha256=MODEL["model_sha256"], bytes=MODEL["model_bytes"], load_ns=100000, source=10000 + count,
                 count=count, capacities=caps, mapped_bytes=sum(caps))
    wire.emit("model", **model)
    detail = dict(model=model, pss_samples=[], rss_high_water_samples=[], dma_buf_sync=wire.syncs,
                  pack=[], clocks=[], project_rpc_ns=[])

    def phase(name, index, at):
        wire.now = at
        pss, rss = spec["pss_samples"][index], spec["rss_high_water_samples"][index]
        detail["pss_samples"].append(pss)
        detail["rss_high_water_samples"].append(rss)
        wire.emit(name, at_ns=at, pss_bytes=pss, rss_high_water_bytes=rss)

    record = deepcopy(synthetic.CASES["mapping"]["trial"])
    record["scope"] = wire.mode
    record["session"].update(generation=generation, max_map_bytes=268435456, iova_bytes=None, mapped_budget_bytes=wire.budget)
    start = generation + 1_000_000
    phase("cold_start", 0, start)
    wire.rpc(1, extent=wire.budget, name_id=count)
    if denied:
        record["route"] = CASES["denial"]
        wire.close("InsufficientCapacity")
        return record, detail

    base = 0
    for i, size in enumerate(caps):
        arena = "activation" if i == io else "weight"
        wire.allocate(arena, size)
        record["mappings"].append(dict(arena=arena, handle=i + 1, generation=generation, capacity=size, alignment=128,
                                       rights="rw" if i == io else "r", owner="session", cache_policy="explicit",
                                       domain="shared_ddr", iova=None, dsp_relative_bytes=base, map_rc=0, map_ns=30000, unmap_rc=0))
        base += size

    names = tensor_names()
    weights = record["weights"]
    for segment, stop in enumerate(spec["cuts"]):
        first = len(weights)
        offset = 0
        wire.sync(segment + 1, 3)
        for index in range(first, stop):
            weight = synthetic.weight(synthetic.INVENTORY[index], index + 1, segment, generation, offset, False)
            weights.append(weight)
            tensor = next(names)
            size = weight["view"]["extent"]
            wire.emit("pack", tensor=tensor, mapping=segment, offset=offset, extent=size, ns=100000,
                      samples=sample_word(weight), key=weight["key"])
            detail["pack"].append(dict(tensor=tensor, name_id=index + 1, pack_and_oracle_ns=100000))
            offset += size
        wire.sync(segment + 1, 7)
        wire.emit("readonly", id=segment + 1, rc=0)
        for index in range(first, stop):
            view = weights[index]["view"]
            m, k = view["shape"]
            wire.rpc(3, dict(samples=sample_word(weights[index]), cache_w_us=5), weight=segment + 1, name_id=index + 1,
                     offset=view["offset"], extent=view["extent"], m=m, k=k)

    cold_end = start + spec["cold_ns"]
    ready = cold_end + 1_000_000
    phase("cold_end", 1, cold_end)
    phase("warm_start", 2, ready)
    y_offset = 384 + (2097152 if count == 1 else 7864320)
    for seq in range(2 * count):
        index = seq % count
        view = weights[index]["view"]
        m, k = view["shape"]
        w, x, y = synthetic.INVENTORY[index]["ranges"]
        ident = view["mapping"] + 1
        inp = 0xc2fe0000 if seq % 2 else 0x42fe0000
        out = inp ^ 0x00800000
        wire.sync(io + 1, 3)
        wire.sync(io + 1, 7)
        reply = dict(samples=sample_word(weights[index]), kernel=0x31494d48, reused=int(seq > 0), checked=256 * m,
                     staged_w_bytes=w, panels=1, x_packs=4, grant=8388608, input_word=inp, output_word=out,
                     cache_x_us=2, cache_y_us=3, power_rc=1)
        wire.rpc(4, reply, seq=seq, slot_generation=seq + 1, name_id=index + 1, weight=ident, activation=io + 1,
                 offset=view["offset"], extent=w, m=m, k=k, x_offset=128, y_offset=y_offset)
        wire.sync(io + 1, 1)
        wire.sync(io + 1, 5)
        wire.emit("checked", seq=seq, input_word=inp, output_word=out, words=256 * m, guards=4)
        detail["project_rpc_ns"].append(1_000_000)
        detail["clocks"].append(dict(power_get_rc=1, hz=None, dcvs=None))
        record["calls"].append(dict(seq=seq, name_id=index + 1, copies=[], staged_w_bytes=w,
            weight=dict(handle=ident, generation=generation, offset=view["offset"], extent=w),
            input=synthetic.activation("input", io, generation, k, 128, x),
            result=synthetic.activation("result", io, generation, m, y_offset, y),
            cache=dict(w=dict(bytes=0, ns=0), x=dict(bytes=x, ns=2000), y=dict(bytes=y, ns=3000)),
            stub=dict(input_bytes=[64], device_id=75, route="mapped", completed_seq=seq, rc=0)))

    done = ready + spec["warm_ns"]
    phase("warm_end", 3, done)
    detail["oracle_bytes"] = spec["oracle_bytes"]
    wire.emit("decode", source=model["source"], oracle_bytes=spec["oracle_bytes"])
    wire.close(None)
    record.update(cold=dict(start=start, end=cold_end, mode="direct"), warm=dict(start=ready, end=done, maps=[]),
                  cpu_decode=dict(source="original_q8_0", readable=True, retained_packed_bytes=0),
                  maximum_sampled_pss_bytes=max(spec["pss_samples"]), peak_pss_bytes=None, vtcm_granted_bytes=8388608,
                  derived_vtcm_reservation_bytes=spec["reservation"], vtcm_scratch_peak_bytes=None)
    return record, detail


def ownership(wire):
    mode, generation = wire.mode, wire.generation
    controls = {
        "echo": (None, ["io", "first", "second", "close_io"]),
        "short_alloc": ("PartialAllocation", ["short_io", "release_io"]),
        "bad_map": ("MapFailed", ["failed_map", "release_io"]),
        "bad_unmap": ("UnmapFailed", ["io", "first", "second", "failed_unmap"]),
    }
    reason, parts = controls[mode]
    # Reuse the frozen two-view oracle. The measured wire has dense handles,
    # a one-page short grant, and unnormalized positive descriptor errors.
    record = synthetic.ownership_input({"order": ["weights", *parts, "close_w"]})
    record["generation"] = generation
    if reason:
        record["outcome"] = dict(status="failed", route=None, reason=reason)
    for event in record["events"]:
        if "generation" in event:
            event["generation"] = generation
        for key in ("handle", "weight", "activation"):
            if event.get(key):
                event[key] -= 500
        if event.get("rc"):
            event["rc"] = 14 if mode == "bad_map" else 72
    if mode == "short_alloc":
        record["events"][3].update(requested=8192, granted=4096)

    stale = []
    wire.rpc(1, extent=wire.budget)
    wire.allocate("weight", 4096)
    wire.sync(1, 3)
    wire.sync(1, 7)
    wire.emit("readonly", id=1, rc=0)
    wire.rpc(3, dict(samples=0x84930217, cache_w_us=1), weight=1, extent=4096)
    wire.allocate("activation", 8192 if mode == "short_alloc" else 4096)
    if mode in ("echo", "bad_unmap"):
        for seq, value in enumerate((0x77553311, 0x88664422)):
            wire.sync(2, 3)
            wire.emit("produce", seq=seq, value=value)
            wire.sync(2, 7)
            args = dict(seq=seq, slot_generation=seq + 1, weight=1, activation=2, x_offset=128, y_offset=256)
            if seq:
                stale.append(wire.rpc(5, {"status": 4}, generation=generation - 1, **args))
                stale.append(wire.rpc(5, {"status": 4}, **dict(args, slot_generation=1)))
                wire.sync(2, 1)
                wire.emit("stale_guard", seq=seq, observed=value ^ 0xffffffff)
                wire.sync(2, 5)
            wire.rpc(5, dict(input_word=value, output_word=value), **args)
            wire.sync(2, 1)
            wire.emit("consume", seq=seq, observed=value)
            wire.sync(2, 5)
    wire.close(reason)
    return record, dict(dma_buf_sync=wire.syncs, stale_denials=stale)


def projected_trial(record):
    trial_copy = dict(record, session=record["session"].copy(), mappings=[])
    session = trial_copy["session"]
    session["iova_bytes"] = session.pop("mapped_budget_bytes")
    for mapping in record["mappings"]:
        item = mapping.copy()
        item["iova"] = item.pop("dsp_relative_bytes")
        trial_copy["mappings"].append(item)
    if record["route"]["status"] == "ok":
        trial_copy["peak_pss_bytes"] = trial_copy.pop("maximum_sampled_pss_bytes")
        trial_copy["vtcm_scratch_peak_bytes"] = trial_copy.pop("derived_vtcm_reservation_bytes")
    return trial_copy


def expected(denied):
    analysis = deepcopy(CASES["analysis"])
    if denied:
        analysis["measured_summary"]["inventory"] = {"route": CASES["denial"]}
        # A preflight denial contributes no work or intervals to either ledger.
        disposition = dict(route=None, reason="InsufficientCapacity", status="unsupported", cold_ns=None,
                           warm_ns=None, peak_pss_bytes=None, vtcm_scratch_peak_bytes=None)
        for key, pair in analysis["portable_projection"]["mapping"].items():
            if isinstance(pair, list):
                pair[1] = disposition.get(key, 0)
    return analysis


def fixture_files(variant):
    denied = variant in ("limited", "false_limit")
    meta = provenance((128 if variant == "limited" else 1536) << 20)
    analysis = expected(denied)
    record = deepcopy(CASES["record"])
    mapping = dict(synthetic.CASES["mapping"]["record"], kind="measured", trials=[],
                   model_sha256=MODEL["model_sha256"], model_bytes=MODEL["model_bytes"])
    record.update(mapping=mapping, provenance=meta, measured_summary=analysis["measured_summary"], ownership={}, diagnostics={})
    projection = record["portable_projection"]
    projection.update(mapping=dict(mapping, kind="synthetic", trials=[]), ownership={})
    files = {}
    for i, mode in enumerate(MODES, 1):
        generation = i * 1_000_000_000
        wire = Wire(mode, generation, meta["budget_bytes"])
        cmd = meta["commands"][mode] = command(meta, mode, generation)
        if mode in ("projection", "inventory"):
            item, detail = trial(wire, denied and mode == "inventory")
            cmd.update(failure=item["route"]["reason"], missing_export=False)
            mapping["trials"].append(item)
            projection["mapping"]["trials"].append(projected_trial(item))
        else:
            item, detail = ownership(wire)
            record["ownership"][mode] = item
            events = [dict(e, rc=-5) if e.get("rc") else e for e in item["events"]]
            projection["ownership"][mode] = dict(item, events=events)
        record["diagnostics"][mode] = detail
        files[mode + ".out"] = b"".join(map(encode, wire.rows))
        files[mode + ".err"] = b"cdsp UNSIGNED_PD_SUPPORT id=1 rc=0 value=1\n"
    files["candidate.json"] = encode(record)
    files["metadata.json"] = encode(meta)
    files["analysis.json"] = encode(analysis)
    return files


def candidate_input(files, case):
    # Decode anew to break all aliases, including between the two ledgers.
    data = json.loads(files["candidate.json"])
    if case.get("relabel_projection"):
        data["mapping"] = dict(data["portable_projection"]["mapping"], kind="measured")
    if "nonfinite" in case:
        case = dict(case, set={k: float(v) for k, v in case["nonfinite"].items()})
    return synthetic.apply_case(data, case)


def write_capture(run, base, case):
    # Materialize only the documents edited by this case. Rehash semantic
    # mutations; exercise stale file/detached digests as separate faults.
    files = base.copy()
    changed = {}
    for path in (*case.get("set", {}), *case.get("drop", [])):
        key, field, *_ = path.split(".")
        if key == "raw":
            changed.setdefault("raw", {})[field] = [json.loads(line) for line in files[field + ".out"].splitlines()]
        else:
            changed[key] = json.loads(files[key + ".json"])
    synthetic.apply_case(changed, case)
    for mode, rows in changed.pop("raw", {}).items():
        files[mode + ".out"] = b"".join(map(encode, rows))
    for key, obj in changed.items():
        files[key + ".json"] = encode(obj)
    if "omit" in case:
        del files[case["omit"]]
    manifest = [dict(path=name, bytes=len(data), sha256=digest(data)) for name, data in sorted(files.items())]
    files["manifest.json"] = encode(synthetic.apply_case(manifest, case.get("manifest", {})))
    sha = "0" * 64 if case.get("corrupt_digest") else digest(files["manifest.json"])
    files["manifest.sha256"] = (sha + "\n").encode()
    if "tamper" in case:
        name = case["tamper"]
        files[name] = files[name].replace(b"value=1", b"value=0") if name.endswith(".err") else files[name] + b" "
    for name, data in files.items():
        (run / name).write_bytes(data)


class H5MeasuredMappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = {variant: fixture_files(variant) for variant in ("full", "limited", "false_limit")}

    def check(self, validate, argument, case, files):
        if not callable(validate):
            return  # Resolve every mutation on RED before reporting the missing API.
        if "error" in case:
            with self.assertRaises(ValueError) as result:
                validate(argument)
            self.assertEqual(str(result.exception), case["error"])
        else:
            report = validate(argument)
            for key, value in json.loads(files["analysis.json"]).items():
                self.assertEqual(encode(report[key]), encode(value), key)

    def test_candidate_accounting_and_controls(self):
        validate = checker("validate_measured_candidate")
        group = CASES["candidate"]
        for case in group["valid"] + group["invalid"]:
            with self.subTest(case=case["case"]):
                files = self.fixtures[case.get("variant", "full")]
                self.check(validate, candidate_input(files, case), case, files)
        if not callable(validate):
            self.fail(MISSING)

    def test_capture_integrity_and_replay(self):
        validate = checker("validate_measured_capture")
        group = CASES["capture"]
        for case in group["valid"] + group["invalid"]:
            with self.subTest(case=case["case"]), TemporaryDirectory() as directory:
                files = self.fixtures[case.get("variant", "full")]
                run = Path(directory)
                write_capture(run, files, case)
                self.check(validate, run, case, files)
        if not callable(validate):
            self.fail(MISSING)


if __name__ == "__main__":
    unittest.main()

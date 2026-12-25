#!/usr/bin/env python3
"""H5.2E.RED: python3 -B tools/ai/test_h5_dma_overlap.py -v

Offline contract for h5_dma_overlap.py. Each API returns a report containing
at least the tested fields or raises ValueError(reason). No board, SDK, model,
wall clock, transport, or approval is involved.

* validate_plan_case(record): check the explicit VTCM layout against every
  live acquisition, not the request size or a previous grant.
* validate_scheduler_trace(record): replay slot ownership, including contained
  denials. These adversarial abstract producers can complete in any order;
  they do not imply concurrent descriptors on the v75 DMA channel.
* validate_overlap_evidence(record): reconcile three forced routes, a separate
  serialized ping-pong control, diagnostic timelines and matched raw timings.
  The challenge covers three W8 slabs, not end-to-end prefill. Even positive
  fixture deltas leave device proof BLOCKED and the synchronous route intact.
"""

import hashlib
import json
import random
import struct
import unittest
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

if __package__:
    from . import test_h5_mapping as synthetic
else:
    import test_h5_mapping as synthetic


HERE = Path(__file__).resolve().parent
CASES = synthetic.fixture("dma_overlap_cases.json")
SESSION = synthetic.fixture("session_cases.json")
MISSING = "unsupported: tools/ai/h5_dma_overlap.py missing"


def plan_input(case):
    group = CASES["plan"]
    profile = group["profiles"][case.get("profile", "ping")]
    record = deepcopy(group["record"])
    record.update(variant=profile["variant"], tokens=profile["tokens"], pv_stress=profile["pv_stress"],
                  regions={}, acquisitions=[])
    # Hand-placed regions, not the candidate allocator. Offsets are relative
    # to the aligned binding; fragment offsets are relative to the raw grant.
    for part in profile["parts"]:
        record["regions"].update(deepcopy(group["regions"][part]))
    for grant_id, (size, residue, origin) in enumerate(case.get("grants", [[profile["span"], 0, 0]]), 101):
        record["acquisitions"].append(dict(grant_id=grant_id, granted_bytes=size, base_mod_2048=residue,
                                           fragments=[[0, size]], revoked=False,
                                           binding=dict(grant_id=grant_id, offset=origin, span_bytes=profile["span"])))
    return synthetic.apply_case(record, case)


def scheduler_input(case):
    group = CASES["scheduler"]
    record = deepcopy(group["record"])
    record["plan"] = plan_input({"profile": "mixed"})
    record["role"] = case.get("role", "weight")
    events = record["events"] = []
    # Visibility oracle only: a producer changes physical bytes on completion.
    # A delayed reader or outgoing store samples the word then present, not
    # a saved copy from submission. Never enforce interlocks in this adapter.
    words = ["00000000", "00000000"]
    order = case["order"] if "order" in case else group["traces"][case["trace"]]
    for index, name in enumerate(order):
        if name in group["controls"]:
            event = deepcopy(group["controls"][name])
        else:
            key, _, suffix = name.partition(".")
            op, ticket, fence = group["work"][key]
            slot, generation, tile, word = group["occupants"][ticket]
            event = dict(op=op, slot=slot, slot_generation=generation, tile=tile, fence=fence,
                         epoch=7, request_id=100, generation=8, grant_id=101)
            if suffix == "done":
                event.update(op=op + "_done", rc=0)
                if op == "fill":
                    words[slot] = word
                event["observed"] = words[slot]
            elif suffix:
                raise KeyError(name)
            elif op == "fill":
                event["word"] = word
        event["at_us"] = index * 10
        events.append(event)
    return synthetic.apply_case(record, case)


@lru_cache(maxsize=1)
def challenge():
    # Three distinct M32 slabs. Constant signed codes make the physical
    # permutation immaterial. Append 32 unit scales and 32 raw signed sums.
    # Each input row is constant 127*(t+1), so its quantized code is 127 and
    # its scale is t+1. All reference FP32 products are exactly representable.
    codes = (1, -2, 3)
    slabs = []
    for code in codes:
        packed = struct.pack("<b", code) * 65536 + struct.pack("<f", 1) * 32 + struct.pack("<i", 2048 * code) * 32
        slabs.append(hashlib.sha256(packed).hexdigest())
    x, y = hashlib.sha256(), hashlib.sha256()
    for token in range(1, 257):
        x.update(struct.pack("<f", 127 * token) * 2048)
        for code in codes:
            y.update(struct.pack("<f", 2048 * code * 127 * token) * 32)
    return x.hexdigest(), y.hexdigest(), tuple(slabs)


def timeline(name, route, schedule, slabs):
    group = CASES["evidence"]
    spec = group["timelines"][schedule]
    line = dict(clock="HAP_perf_get_time_us", unit="us", activity_source="synthetic_intervals",
                begin_us=0, final_fence_us=spec["end"], stages=[], warm_packed_w_copy_bytes=0,
                dma_submissions=0 if name == "sync" else 3, dma_bytes=0 if name == "sync" else 197376)
    for index, times in enumerate(spec["stages"]):
        slot = route["slots"][index]
        stage = dict(zip(group["timestamps"], times, strict=True))
        stage.update(slot=slot, slot_generation=1 + route["slots"][:index].count(slot),
                     mapping=0, mapping_generation=7, src_offset=252641280 + 65792 * index,
                     dst_offset=(36864, 104448)[slot], bytes=65792, fence_id=index + 1,
                     source_sha256=slabs[index], staged_sha256=slabs[index], after_sha256=slabs[index],
                     prefix="a5" * 128, suffix="5a" * 128, descriptor=None)
        if name != "sync":
            # Capture the submitted length separately from DONE and residual
            # bytes after dmwait. No wire address or method-8 bulk RPC.
            stage["descriptor"] = dict(submitted=0x30000000 | 65792, completed=0xb0000000, dmwait=0)
        line["stages"].append(stage)
    return line


def summary(samples):
    # Nearest rank, whole samples; throughput uses the aggregate denominator.
    durations = sorted(s["end_ns"] - s["start_ns"] for s in samples)
    n = len(durations)
    result = {f"p{p}_ns": durations[(p * n - 1) // 100] for p in (50, 95, 99)}
    result.update(fixture_tokens_per_s=n * 256 * 1_000_000_000 // sum(durations),
                  mean_stall_ns=sum(s["stall_ns"] for s in samples) // n,
                  mean_queue_ns=sum(s["queue_ns"] for s in samples) // n)
    return result


@lru_cache(maxsize=6)
def evidence_bytes(count, schedule, timing):
    group = CASES["evidence"]
    record = deepcopy(group["record"])
    provenance = record["provenance"] = deepcopy(SESSION["evidence"]["record"]["provenance"])
    for key in SESSION["evidence"]["pins"]:
        provenance[key] = synthetic.BASELINE["settings"][key]
    if schedule == "absent":
        record["comparison"] = None
        return json.dumps(record).encode()

    x, y, slabs = challenge()
    comparison = record["comparison"] = dict(trials=count, input_sha256=x, reference_sha256=y,
                                              claims=group["claims"][schedule], arms={})
    arms = comparison["arms"]
    for name, route in group["routes"].items():
        path = schedule if name == "ping" else route["timeline"]
        plan = plan_input({"profile": route["profile"]})
        arms[name] = dict(variant=plan["variant"], executed=plan["variant"], serialized=route["serialized"],
                          api=route["api"], plan=plan, input_sha256=x, reduction_order="ascending-k32",
                          timeline=timeline(name, route, path, slabs), samples=[])

    # Balanced seeded timing perturbations and a fresh execution permutation
    # per matched block. No detailed diagnostic intervals in the timed rows.
    rng = random.Random(record["seed"])
    steps = list(range(-(count // 2), count // 2 + 1))
    if count % 2 == 0:
        steps.remove(0)
    rng.shuffle(steps)
    for seq, step in enumerate(steps, 1):
        order = list(arms)
        if timing != "fixed_order":
            rng.shuffle(order)
        if timing == "fixed_delay":
            step = 0
        for position, name in enumerate(order):
            start = 1_000_000_000 + (4 * (seq - 1) + position) * 50_000_000
            base, stall, queue = group["timing_us"]["serialized" if name == "ping" and schedule == "queued" else name]
            end = start + (base + step) * 1000
            arms[name]["samples"].append(dict(seq=seq, order=position, config=name, delay_us=step + 500,
                                               start_ns=start, fence_ns=end - 100, end_ns=end,
                                               stall_ns=stall * 1000 + step * 100, queue_ns=queue * 1000 + step * 10,
                                               reduction_order="ascending-k32", output_sha256=y, finite=True, status="ok"))
    for arm in arms.values():
        arm["reported"] = summary(arm["samples"])
    # A fresh JSON document per control: no aliasing across plan, transfer,
    # execution, or reference fields even when their bytes should match.
    return json.dumps(record, separators=(",", ":")).encode()


def evidence_input(case):
    record = json.loads(evidence_bytes(case.get("trials", 1000), case.get("schedule", "overlap"),
                                       case.get("timing", "random")))
    comparison = record["comparison"]
    if "corrupt_guard" in case:
        guard = case["corrupt_guard"]
        stage = comparison["arms"]["ping"]["timeline"]["stages"][2]
        stage[guard] = stage[guard][:-2] + "00"
    if case.get("corrupt_reference"):
        # Agreement of all four routes with a stale reference is not parity.
        wrong = comparison["reference_sha256"] = "0" * 64
        for arm in comparison["arms"].values():
            for row in arm["samples"]:
                row["output_sha256"] = wrong
    return synthetic.apply_case(record, case)


class H5DmaOverlapTests(unittest.TestCase):
    def check_cases(self, group, api, prepare):
        validate = None
        if (HERE / "h5_dma_overlap.py").is_file():
            if __package__:
                from . import h5_dma_overlap
            else:
                import h5_dma_overlap
            validate = getattr(h5_dma_overlap, api)
        for case in group["valid"] + group["invalid"]:
            with self.subTest(case=case["case"]):
                record = prepare(case)
                if validate is None:
                    continue  # Exercise every mutation path before the explicit RED failure.
                if "error" in case:
                    with self.assertRaises(ValueError) as result:
                        validate(record)
                    self.assertEqual(str(result.exception), case["error"])
                else:
                    report = validate(record)
                    for key, expected in case["expect"].items():
                        self.assertEqual(json.dumps(report[key], sort_keys=True, allow_nan=False),
                                         json.dumps(expected, sort_keys=True, allow_nan=False), key)
        if validate is None:
            self.fail(MISSING)

    def test_scratch_layout_and_live_grants(self):
        self.check_cases(CASES["plan"], "validate_plan_case", plan_input)

    def test_interlocks_and_drain(self):
        self.check_cases(CASES["scheduler"], "validate_scheduler_trace", scheduler_input)

    def test_unprotected_refill_really_changes_the_delayed_consumers_bytes(self):
        for case in CASES["scheduler"]["invalid"]:
            if "witness" not in case:
                continue
            with self.subTest(case=case["case"]):
                events = scheduler_input(case)["events"]
                first, second = [e["word"] for e in events if e["op"] == "fill"]
                victim = next(e for e in events if e.get("fence") == case["witness"] and e["op"].endswith("_done"))
                self.assertNotEqual(first, second)
                self.assertEqual(victim["slot_generation"], 1)
                self.assertEqual(victim["observed"], second)

    def test_variants_serial_control_and_randomized_timings(self):
        self.check_cases(CASES["evidence"], "validate_overlap_evidence", evidence_input)


if __name__ == "__main__":
    unittest.main()

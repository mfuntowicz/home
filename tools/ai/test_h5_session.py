#!/usr/bin/env python3
"""H5.2C.RED: python3 -B tools/ai/test_h5_session.py -v

Offline replay contract for h5_session.py. No driver, model, clock or subprocess.
* validate_lifecycle_scenario(record) replays ordered owner/transport events.
  A correctly contained denial is valid evidence of failure, not success.
  Reader faults model the queue hazard only; they do not enable a worker.
* validate_executor_trace(record) checks a forced synchronous FP32 pair against
  its immutable C0 registration, actual grants, dispatches and two independent
  plain method-6 result bindings. The physical completion span includes gaps;
  the byte-exact comparisons and legal write sets do not.
* validate_session_evidence(record) reconciles that pair with a separate raw
  mixed-load ledger and its provenance. Only accepted data calls count toward
  10,000, not setup, ACKs, cancellations before dispatch or recovery.

Each returns a report with the tested fields or raises ValueError(reason).
Replay is structural, not authentication. All payloads and timelines here are
synthetic. A real traffic capture and independent board review remain required.
"""

import hashlib
import json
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
CASES = synthetic.fixture("session_cases.json")
INVENTORY = synthetic.fixture("measured_cases.json")["inventory"]
BASELINE = synthetic.BASELINE
MISSING = "unsupported: tools/ai/h5_session.py missing"


def lifecycle_input(case):
    group = CASES["lifecycle"]
    record = deepcopy(group["record"])
    record["transport"] = case.get("transport", "bounded_rpc")
    record["events"] = [deepcopy(event) for part in case["order"] for event in group["parts"][part]]
    return synthetic.apply_case(record, case)


def plan_digest(plan):
    # C0 v1, not a hash of Python's JSON rendering. Keep the table offsets and
    # lengths fixed even for malformed controls. Reseal structural corruptions
    # so a digest check alone cannot pass these tests.
    image = bytearray(struct.pack("<4IQ32s32x8I", plan["version"], plan["byte_order"], plan["byte_len"],
                                  plan["packing_revision"], plan["plan_id"], bytes.fromhex(plan["model_sha256"]),
                                  plan["required_caps"], plan["max_tokens"], plan["op_count"], plan["ops_offset"],
                                  plan["tensor_count"], plan["tensors_offset"], plan["scratch_bytes"], plan["alias_count"]))
    for op in plan["ops"]:
        image.extend(struct.pack("<12I", op["id"], op["code"], op["weight"], op["input"], op["output"], op["depends_on"],
                                 op["m"], op["k"], op["n"], op["last_m"], op["last_k"], op["last_n"]))
    for v in plan["tensors"]:
        image.extend(struct.pack("<4I3Q12I", v["name_id"], v["slot"], v["mapping"], v["role"], v["generation"],
                                 v["offset"], v["extent"], v["dtype"], v["rank"], *v["shape"], *v["strides"],
                                 v["scale_group"], v["scale_offset"], v["first_op"], v["last_op"], v["alias_slot"], v["rights"]))
    return hashlib.sha256(image).hexdigest()


@lru_cache(maxsize=None)
def payload(width, start, tokens, sign, flip_last=False):
    # Token t, channel c contains sign*(1+t+c). Stream every little-endian
    # binary32 word; no multi-MiB tensor allocation or sampled-only checksum.
    length = width + start + tokens - 1
    ramp = memoryview(struct.pack(f"<{length}f", *range(sign, sign * (length + 1), sign)))
    digest = hashlib.sha256()
    for t in range(start, start + tokens):
        row = ramp[4 * t:4 * (t + width)]
        if flip_last and t == start + tokens - 1:
            digest.update(row[:-4])
            last = bytearray(row[-4:])
            last[0] ^= 1  # one ULP in the very last live channel
            digest.update(last)
        else:
            digest.update(row)
    return digest.hexdigest()


def resources(index, packs, grants):
    group = CASES["executor"]
    tid = 31 + index
    steps = {name: dict(thread=tid, at_us=stamp, rc=0) for name, stamp in group["steps_us"].items()}
    cookie = 200 + index  # opaque acquisition-local identity, never an address
    steps["crm_acquire"].update(context=100 + index, requested_bytes=8 << 20)
    steps["vtcm_query"].update(context=100 + index, grant_id=cookie, granted_bytes=grants[index])
    # W8 K=2048: aligned bias, four float temporaries, one M32 weight slab,
    # four accumulator slots and one 133120-byte X area per live 64-token pack.
    skip = index * 128
    steps["bind_scratch"].update(grant_id=cookie, capacity=grants[index], bias_skip=skip,
                                 reservation_bytes=135168 + 133120 * packs + skip)
    for name in ("hmx_lock", "hmx_unlock", "crm_release"):
        steps[name]["context"] = 100 + index
    steps["execute"].update(grant_id=cookie, issued={"reads": 4, "writes": 2, "dma": 0})
    steps["drain"].update(completed={"reads": 4, "writes": 2, "dma": 0})
    return dict(execution_thread=tid, clock="HAP_perf_get_time_us", steps=steps,
                release_requested_us=750, release_bound_us=100, idle_us=900)


def turn(record, index, dispatch, start, n, grants):
    group = CASES["executor"]
    x, y1, y3 = group["plan"]["tensors"][2:]
    m, k = BASELINE["inventory"][0]["m"], BASELINE["inventory"][0]["k"]
    xb, yb = n * k * 4, n * m * 4
    x_hash = payload(k, start, n, 1)
    ids = dict(plan_id=42, session_id=11, epoch=7, sequence_id=51, sequence_no=index + 1,
               generation=8 + index, request_id=100 + index)
    submit = 1_000_000_000 * (index + 1)
    request = dict(ids, start_position=start, valid_tokens=n, cancel_token=88 + index, deadline_ns=submit + 500_000_000)
    completion = dict(ids, status=0, failed_op=0xffffffff, routes=1, end_position=start + n, mapping=6, finite=1,
                      output_offset=y1["offset"], output_bytes=y3["offset"] - y1["offset"] + yb,
                      elapsed_ticks=850, macs=2 * n * m * k)
    packs = (n + 63) // 64
    ops, references, readbacks = [], [], []
    for i, (view, sign) in enumerate(((y1, 1), (y3, -1))):
        weight = group["plan"]["tensors"][i]
        name = group["weights"][i]
        digest = payload(m, start, n, sign)
        op_id = group["plan"]["ops"][i]["id"]
        references.append(dict(deepcopy(BASELINE["routes"]["m6"]["body"]), tensor=name, input_sha256=x_hash,
                               m=m, k=k, n=n, checked=n * m, sha256=digest))
        ops.append(dict(op_id=op_id, dispatch=dispatch, device="cdsp", implementation="hmx.w8", tag="HMI1", mode=7,
                        status=0, checked=n * m, tensor=name, weight_handle=weight["mapping"] + 1,
                        weight_offset=weight["offset"], staged_w_bytes=weight["extent"], input_slot=x["slot"],
                        input_sha256=x_hash, output_slot=view["slot"], offset=view["offset"], written_bytes=yb,
                        m=m, k=k, n=n, last_n=(n - 1) % 32 + 1, x_packs=packs, panels=1, epilogue="fp32"))
        readbacks.append(dict(slot=view["slot"], mapping=6, offset=view["offset"], bytes=yb, sha256=digest))
    gaps = ((0, x["offset"]), (x["offset"] + xb, y1["offset"]), (y1["offset"] + yb, y3["offset"]),
            (y3["offset"] + yb, group["activation_capacity"]))
    guards = [dict(offset=a, checked_bytes=b - a, changed_bytes=0) for a, b in gaps]
    return dict(dispatch=dispatch, submit_ns=submit, returned_ns=submit + 5_000_000, request=request,
                bindings=deepcopy(record["mappings"]), plan_digest=record["plan"]["digest"],
                input_before=x_hash, input_after=x_hash, published_x_bytes=xb, acquired_y_bytes=2 * yb,
                resources=resources(index, packs, grants), ops=ops, completion=completion,
                references=references, readbacks=readbacks, guards=guards)


def executor_input(case):
    group = CASES["executor"]
    record = deepcopy(group["record"])
    workload = group["workloads"][case.get("variant", "primary")]
    record["tokens"] = workload["tokens"]
    # The layer-8 gate and up straddle the first H5.2B segment cut. Enlarge
    # only the activation segment for two independently guarded 512-row views.
    capacities = INVENTORY["capacities"][:-1] + [group["activation_capacity"]]
    record["mappings"] = [dict(handle=i + 1, generation=7, capacity=size, alignment=128,
                               rights=3 if i == 6 else 1, owner=2 if i == 6 else 1, cache_policy=1)
                          for i, size in enumerate(capacities)]
    plan = record["plan"] = deepcopy(group["plan"])
    plan["model_sha256"] = BASELINE["settings"]["model_sha256"]
    synthetic.apply_case(plan, {"set": case.get("plan_set", {})})
    plan["digest"] = plan_digest(plan)
    record["registration"] = dict(host_digest=plan["digest"], dsp_digest=plan["digest"], immutable=True,
                                  host_rc=0, dsp_rc=0, writes=0, epoch=7)
    calls, turns = [], []

    def call(op, kind, request_id=None, ops=()):
        calls.append(dict(id=len(calls) + 1, op=op, kind=kind, request_id=request_id,
                          logical_ops=list(ops), tensor_arg_bytes=0, packed_w_copy_bytes=0, rc=0))
        return len(calls)

    call("negotiate", "setup")
    call("register", "setup")
    start = 0
    for index, n in enumerate(workload["chunks"]):
        if index:
            call("check_epoch", "recovery")  # control only, no graph replay
        dispatch = call("execute", "data", 100 + index, (17, 18))
        turns.append(turn(record, index, dispatch, start, n, workload["grants"]))
        call("ack", "ack", 100 + index)
        start += n
    call("close", "teardown")
    record.update(calls=calls, turns=turns)
    last = turns[-1]
    if case.get("exchange"):
        a, b = last[case["exchange"]]
        for field in case["fields"]:
            a[field], b[field] = b[field], a[field]
    if case.get("flip_last"):
        req = last["request"]
        last["readbacks"][1]["sha256"] = payload(7680, req["start_position"], req["valid_tokens"], -1, True)
    return synthetic.apply_case(record, case)


def resource_faults():
    # Failure at *any* step, including after HMI1, invalidates a success trace.
    group = CASES["executor"]
    for step in group["steps_us"]:
        prefix = f"turns.0.resources.steps.{step}"
        for fault in group["resource_faults"]:
            path = prefix + "." + fault["field"]
            mutation = {"set": {path: fault["value"]}} if "value" in fault else {"drop": [path]}
            yield dict(mutation, case=f"{step}_{fault['case']}", error=fault["error"])


def traffic_cycle(epoch, sizes, count):
    # Compact raw echo observations, distinct by epoch AND request. The slot,
    # request IDs and generations intentionally repeat across session resets.
    requests = []
    for index in range(count + 1):
        cancel = index == count // 2
        number = index + 1
        token = struct.pack("<II", epoch, number).hex() * sizes[index % len(sizes)]
        start = epoch * 1_000_000 + 1000 * index
        reply = dict(epoch=epoch, request_id=number, generation=number, output=token, rc=0, at_ns=start + 30)
        resolution = dict(request_id=number, status="cancelled" if cancel else "ok", at_ns=start + 40)
        requests.append(dict(request_id=number, generation=number, accepted_ns=start, deadline_ns=start + 100,
                             input=token, submit_ns=None if cancel else start + 10,
                             cancel_ns=start + 5 if cancel else None, replies=[] if cancel else [reply],
                             resolutions=[resolution], guards=["a5" * 16, "5a" * 16], returned_generation=number))
    return dict(epoch=epoch, session_id=1000 + epoch, slot=1, open_rc=0, register_rc=0, slot_generation=epoch,
                before_first_write="00" * 64, requests=requests, close_rc=0, live_slots=0)


@lru_cache(maxsize=None)
def evidence_bytes(variant):
    group = CASES["evidence"]
    record = deepcopy(group["record"])
    provenance = record["provenance"]
    for key in group["pins"]:
        provenance[key] = BASELINE["settings"][key]
    record["executor"] = executor_input({})
    spec = group["loads"][variant]
    record["cycles"] = [traffic_cycle(epoch, spec["sizes"], spec["calls"]) for epoch in range(1, spec["sessions"] + 1)]
    # Decode a fresh document for each mutation; no shared objects or aliases
    # between request and reply, or between independent test invocations.
    return json.dumps(record, separators=(",", ":")).encode()


def evidence_input(case):
    record = json.loads(evidence_bytes(case.get("variant", "mixed")))
    if "duplicate" in case:
        events = record["cycles"][-1]["requests"][-1][case["duplicate"]]
        events.append(events[0].copy())
    return synthetic.apply_case(record, case)


class H5SessionTests(unittest.TestCase):
    def check_cases(self, api, prepare, cases):
        validate = None
        if (HERE / "h5_session.py").is_file():
            if __package__:
                from . import h5_session
            else:
                import h5_session
            validate = getattr(h5_session, api)
        for case in cases:
            with self.subTest(case=case["case"]):
                record = prepare(case)
                if validate is None:
                    continue  # Exercise every fixture and path on RED before failing.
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

    def test_lifecycle_and_uncertain_completion(self):
        group = CASES["lifecycle"]
        self.check_cases("validate_lifecycle_scenario", lifecycle_input, group["valid"] + group["invalid"])

    def test_exchange_control_keeps_both_individual_products_exact(self):
        # A set-of-checksums oracle would pass: both full results are present,
        # but neither is in its consumer's slot. Exercise this even on RED.
        case = next(c for c in CASES["executor"]["invalid"] if c["case"] == "intact_products_in_opposite_buffers")
        last = executor_input(case)["turns"][-1]
        gate, up = (r["sha256"] for r in last["references"])
        by_offset = {r["offset"]: r["sha256"] for r in last["readbacks"]}
        self.assertNotEqual(gate, up)
        self.assertEqual(by_offset, {4194688: up, 19923584: gate})

    def test_synchronous_shared_input_and_exact_fp32_outputs(self):
        group = CASES["executor"]
        self.check_cases("validate_executor_trace", executor_input, group["valid"] + group["invalid"])

    def test_each_resource_step_is_checked_on_the_execution_thread(self):
        self.check_cases("validate_executor_trace", executor_input, resource_faults())

    def test_mixed_traffic_and_provenance(self):
        group = CASES["evidence"]
        self.check_cases("validate_session_evidence", evidence_input, group["valid"] + group["invalid"])


if __name__ == "__main__":
    unittest.main()

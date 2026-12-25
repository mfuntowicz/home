#!/usr/bin/env python3
"""H5.2B.RED: python3 -B tools/ai/test_h5_mapping.py -v

Offline contract for h5_mapping.py. All observations are synthetic.
* validate_mapping(record) reconciles the pilot and full-inventory ledgers.
  Derive costs and high-water marks from actual ranges, copy events, mapped
  allocations and stub arguments, not from a submitted summary. Report one
  value per trial in order. A preflight limitation is a route decision, not
  evidence of running the fallback. No synthetic result permits promotion.
* validate_ownership(record) replays one slot and its owning session. Reject
  illegal transitions and false success. A faithfully recorded forced failure
  is valid evidence of *denial*: report its cause and disposition, including
  any storage still quarantined until confirmed teardown.

All byte values, counters, ns and ValueError strings are exact. These tests
cannot authenticate captures or prove actual driver support, coherency,
placement, memory use, timing or the absence of hidden device transfers.
"""

import json
import unittest
from copy import deepcopy
from pathlib import Path


HERE = Path(__file__).resolve().parent


def fixture(name):
    return json.loads((HERE / "fixtures" / "h5" / name).read_text(encoding="utf-8"))


BASELINE = fixture("baseline_cases.json")
INVENTORY = [row for row in BASELINE["inventory"] for _ in range(row["count"])]
CASES = fixture("mapping_cases.json")


def apply_case(record, case):
    # Resolve mutations before loading the checker, including on RED. Only
    # explicit additions (e.g. a forbidden cached pointer) may create fields.
    for action in ("set", "add", "drop"):
        changes = case.get(action, {})
        for path in changes:
            obj = record
            parts = path.split(".")
            for part in parts[:-1]:
                obj = obj[int(part) if isinstance(obj, list) else part]
            key = int(parts[-1]) if isinstance(obj, list) else parts[-1]
            if action == "drop":
                del obj[key]
            else:
                if isinstance(obj, dict) and (key in obj) != (action == "set"):
                    raise KeyError(path)
                obj[key] = deepcopy(changes[path])
    return record


def weight(row, name, mapping, generation, offset, copy):
    # C0 physical W8 strides are M32 slab and K32 tile bytes. Use the fixed
    # H5.1 byte inventory, not the implementation's allocation or packer.
    m, k = row["m"], row["k"]
    extent = row["ranges"][0]
    slab, scale = CASES["mapping"]["layout"][str(k)]
    view = {"name_id": name, "role": "weight", "mapping": mapping, "generation": generation,
            "offset": offset, "extent": extent, "rights": "r", "dtype": "w8", "rank": 2,
            "shape": [m, k], "strides": [slab, 1024], "scale_group": 2048, "scale_offset": scale}
    key = {"model_sha256": BASELINE["settings"]["model_sha256"], "name_id": name,
           "packing_revision": 1, "shape": [m, k], "strides": [slab, 1024], "scale_group": 2048,
           "transform": 0, "device_id": 75, "generation": generation}
    samples = []
    for tag, position in enumerate((0, scale - 1, scale, extent - 1)):
        byte = (name + 37 * tag) % 256  # Distinct synthetic boundary markers, not model bytes.
        samples.append({"offset": position, "packed": byte, "registered": byte, "after_reuse": byte})
    return {"view": view, "key": key, "samples": samples,
            "copies": [{"bytes": extent, "ns": 500_000}] if copy else [],
            "publish": {"bytes": extent, "ns": 5000}}


def activation(role, mapping, generation, width, offset, extent):
    return {"role": role, "mapping": mapping, "generation": generation,
            "offset": offset, "extent": extent, "rights": "r" if role == "input" else "w",
            "dtype": "fp32", "rank": 2, "shape": [256, width], "strides": [4 * width, 4],
            "scale_group": 0, "scale_offset": 0}


def trial(scope, variant):
    group = CASES["mapping"]
    record = deepcopy(group["trial"])
    record["scope"] = scope
    session = record["session"]
    pilot = scope == "projection"
    generation = session["generation"] = 7 if pilot else 8
    mappings, weights, calls = record["mappings"], record["weights"], record["calls"]
    if variant == "unsupported":
        session["persistent"] = False
        record["route"] = deepcopy(group["unsupported"])
        return record
    if variant == "limited" and not pilot:
        session["iova_bytes"] = 1_488_187_391  # One byte short after page rounding and live X/Y.
        record["route"] = deepcopy(group["limited"])
        return record

    record.update(deepcopy(group[scope]))
    copy = variant == "copy"
    record["cold"]["mode"] = "copy" if copy else "direct"
    rows = INVENTORY[:1] if pilot else INVENTORY
    # These are fixed legal cuts, not an allocator or an optimal partition.
    cuts = [len(rows)]
    if variant == "segmented":
        session["max_map_bytes"] = 512 << 20
        if not pilot:
            cuts = [32, 64, 153]
    iova = 0x10000000

    def add_mapping(arena, capacity):
        nonlocal iova
        mappings.append({"arena": arena, "handle": 0x100000001 + len(mappings),
                         "generation": generation, "capacity": capacity, "alignment": 128,
                         "rights": "r" if arena == "weight" else "rw", "owner": "session",
                         "cache_policy": "explicit", "domain": "shared_ddr", "iova": iova,
                         "map_rc": 0, "map_ns": 100_000, "unmap_rc": 0})
        iova += capacity

    for end in cuts:
        offset = 0
        for index in range(len(weights), end):
            weights.append(weight(rows[index], index + 1, len(mappings), generation, offset, copy))
            offset += rows[index]["ranges"][0]
        add_mapping("weight", (offset + 4095) & -4096)
    io = len(mappings)
    y_offset = max(row["ranges"][1] for row in rows)
    add_mapping("activation", y_offset + max(row["ranges"][2] for row in rows))
    # Two complete serial sweeps reuse the same bindings. Stub input lengths
    # are observed separately from the application's packed-W copy log.
    for _ in range(2):
        for row, item in zip(rows, weights):
            view = item["view"]
            w, x, y = row["ranges"]
            calls.append({
                "seq": len(calls), "name_id": view["name_id"],
                "weight": {"handle": mappings[view["mapping"]]["handle"], "generation": generation,
                           "offset": view["offset"], "extent": w},
                "input": activation("input", io, generation, row["k"], 0, x),
                "result": activation("result", io, generation, row["m"], y_offset, y),
                "copies": [], "staged_w_bytes": w,
                "cache": {"w": {"bytes": 0, "ns": 0}, "x": {"bytes": x, "ns": 500},
                          "y": {"bytes": y, "ns": 1000}},
                "stub": {"input_bytes": [64], "device_id": 75, "route": "mapped",
                         "completed_seq": len(calls), "rc": 0},
            })
    return record


def mapping_input(case):
    record = deepcopy(CASES["mapping"]["record"])
    for key in ("model_sha256", "model_bytes"):
        record[key] = BASELINE["settings"][key]
    variant = case.get("variant", "direct")
    record["trials"] = [trial("projection", variant)]
    if variant != "unsupported":
        record["trials"].append(trial("inventory", variant))
    return apply_case(record, case)


def ownership_input(case):
    group = CASES["ownership"]
    record = deepcopy(group["record"])
    events = record["events"] = [deepcopy(event) for part in case.get("order", group["order"])
                                 for event in group["parts"][part]]
    if "omit_sync" in case:
        del events[case["omit_sync"]]
    # Independent visibility oracle: an echo over two noncoherent buffers.
    # Writes change only the writer's copy. Neither a submission nor completion
    # moves bytes across the simulated cache boundary. Record the actual bytes
    # seen on each side; the omission switch itself never reaches the checker.
    host_x = dsp_x = dsp_y = host_y = bytes(4)
    for event in events:
        op = event["op"]
        if op == "produce":
            host_x = bytes.fromhex(event["value"])
        elif op == "publish":
            dsp_x = host_x
        elif op == "submit":
            event["observed"] = dsp_x.hex()
        elif op == "complete":
            dsp_y = dsp_x
        elif op == "acquire":
            host_y = dsp_y
        elif op == "consume":
            event["observed"] = host_y.hex()
    return apply_case(record, case)


class H5MappingTests(unittest.TestCase):
    def test_visibility_negative_control(self):
        # The second source differs. Omitting either hand-off must really
        # expose the first payload, not just toggle a "synchronized" flag.
        for case in CASES["visibility"]:
            with self.subTest(case=case["case"]):
                events = ownership_input(case)["events"]
                produced = [e["value"] for e in events if e["op"] == "produce"]
                self.assertNotEqual(produced[0], produced[1])
                for op in ("submit", "consume"):
                    seen = [e["observed"] for e in events if e["op"] == op]
                    self.assertEqual(seen, case["oracle"][op])
                if "omit_sync" in case:
                    self.assertEqual(seen[1], produced[0])
                else:
                    self.assertEqual(seen, produced)

    def check_cases(self, cases, api, prepare):
        if not (HERE / "h5_mapping.py").is_file():
            for case in cases:
                prepare(case)
            self.fail("unsupported: tools/ai/h5_mapping.py missing")
        if __package__:
            from . import h5_mapping
        else:
            import h5_mapping
        validate = getattr(h5_mapping, api)
        for case in cases:
            with self.subTest(case=case["case"]):
                record = prepare(case)
                if "error" in case:
                    with self.assertRaises(ValueError) as result:
                        validate(record)
                    self.assertEqual(str(result.exception), case["error"])
                else:
                    report = validate(record)
                    for key, expected in case["expect"].items():
                        # JSON distinguishes 0 from false and 0.0, unlike ==.
                        self.assertEqual(json.dumps(report[key], sort_keys=True),
                                         json.dumps(expected, sort_keys=True), key)

    def test_session_ownership_and_failure_disposition(self):
        group = CASES["ownership"]
        self.check_cases(CASES["visibility"] + group["valid"] + group["invalid"],
                         "validate_ownership", ownership_input)

    def test_registration_invocation_and_measurements(self):
        group = CASES["mapping"]
        self.check_cases(group["valid"] + group["invalid"], "validate_mapping", mapping_input)


if __name__ == "__main__":
    unittest.main()

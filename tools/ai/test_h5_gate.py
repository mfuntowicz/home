#!/usr/bin/env python3
"""H5.2A0.RED: python3 -B tools/ai/test_h5_gate.py -v

Offline API in tools/ai/h5_gate.py, taking decoded synthetic records only:
* validate_profile(profile, *, vocab_size=128000, min_coverage=0.95) returns
  H5.1 analyze() fields plus logical_macs (whole report and HMX), copy bytes
  by kind, and median_tokens_per_s_256 when optional evidence is attached.
  Bare schema 1 has no provenance claim. Attached evidence binds the pinned
  Q8_0 method-14 control; only total_ns can be the attribution denominator.
* validate_trace(trace) returns graph counts, traffic, high-water and ns times.
  required_ops is the plan inventory, independent of observed events. A logical
  event inherits device/implementation from its physical dispatch. The clock's
  wraps count is explicit per interval, not inferred from a backwards read.
* validate_review(context, manifest_bytes, receipts) returns only the two trusted
  receipt IDs in reviewer order. As in gate_receipts.zig, the context is supplied
  out of band. Invocation identity comes from the log, not submitted JSON.

Rejections raise ValueError('Reason: detail') or ValueError('Reason'). The
fixture reason is exact; unsupported, unrelated exceptions and partial reports
cannot satisfy a negative control. No fixture is hardware or review evidence.
"""

import json
import unittest
from copy import deepcopy
from pathlib import Path


HERE = Path(__file__).resolve().parent


def fixture(name):
    return json.loads((HERE / "fixtures" / "h5" / name).read_text(encoding="utf-8"))


PROFILES = fixture("profile_cases.json")
TRACES = fixture("trace_cases.json")
REVIEWS = fixture("review_cases.json")


def checker():
    # Only the absent route is expected on RED. Never hide a broken import.
    if not (HERE / "h5_gate.py").is_file():
        raise AssertionError("unsupported: tools/ai/h5_gate.py missing")
    if __package__:
        from . import h5_gate
    else:
        import h5_gate
    return h5_gate


def slot(record, path):
    """Dotted fixture paths address existing fields or zero-based array slots."""
    parts = path.split(".")
    for part in parts[:-1]:
        record = record[int(part) if isinstance(record, list) else part]
    return record, int(parts[-1]) if isinstance(record, list) else parts[-1]


def apply_case(record, case):
    for path, value in case.get("set", {}).items():
        obj, key = slot(record, path)
        if isinstance(obj, dict) and key not in obj:
            raise KeyError(path)
        obj[key] = deepcopy(value)
    for path in case.get("drop", []):
        obj, key = slot(record, path)
        del obj[key]
    for key, value in case.get("append", {}).items():
        record[key].append(deepcopy(value))
    return record


def share(total, count, index):
    # Deterministic synthetic durations, preserving even the last ns/us.
    quotient, remainder = divmod(total, count)
    return quotient + (index < remainder)


def hmx_detail(row, count, index):
    host = {key: share(n, count, index) for key, n in row["host_timers"].items()}
    dsp = {key: share(n, count, index) for key, n in row["dsp_timers"].items()}
    dsp.update(row["dsp"])
    dsp.update(
        profile_version=1, panels=1, hmx_idle_us=dsp["locked_total_us"] - dsp["hmx_active_us"],
        sync_calls=2 * dsp["slabs"], x_pack_calls=4, w_stage_calls=dsp["slabs"],
        epilogue_calls=4 * dsp["slabs"], w_vtcm_bytes=dsp["w_ddr_bytes"],
        y_vtcm_bytes=dsp["y_ddr_bytes"], dma_calls=0, dma_bytes=0,
        power_get_rc=0, clk_freq_hz=1000000000, dcvs_enabled=0, max_mips=1000,
        max_bus_bw_lo=0, max_bus_bw_hi=0, hmx_v2_rc=0, hmx_v1_rc=0xffffffff,
        dcvs_rc=0, requested_hmx_corner=65535, requested_perf_mode=0,
        requested_freq_mhz=0, reserved=[0, 0],
    )
    host.update(prepare_ns=0, prepare_calls=0, rpc_calls=1, host_copy_ops=3,
                host_copy_bytes=row["host_copy_bytes"], dsp=dsp)
    return host


def profile_input(case):
    path = case.get("path", "hmx")
    profile = deepcopy(PROFILES[path])
    events = profile["events"] = []
    for run, row in enumerate(PROFILES["runs"]):
        count = row["count"]
        if "replace_run" in case:
            # Change multiplicities without dropping an event or its telemetry.
            source, destination = case["replace_run"]
            count += (run == destination) - (run == source)
        if path == "cpu":
            count *= 16  # schema 1 CPU comparator tiles 256 tokens at N=16
        wall = row["wall_ns" if path == "hmx" else "cpu_wall_ns"]
        for i in range(count):
            event = {
                "seq": len(events), "m": row["m"], "k": row["k"],
                "n": 256 if path == "hmx" else 16, "path": path,
                "dtype": "Q8_0", "wall_ns": share(wall, count, i),
            }
            if path == "hmx":
                event["hmx"] = hmx_detail(row, count, i)
            events.append(event)
    events.append(dict(PROFILES["head"], seq=len(events), wall_ns=PROFILES["head_wall_ns"][path]))
    return apply_case(profile, case)


def review_input(case):
    context = apply_case(deepcopy(REVIEWS["context"]), case)
    log = context["invocations"]
    if "extra_authority" in case:
        log.append(dict(deepcopy(log[0]), **case["extra_authority"]))
    receipts = []
    for index in case.get("votes", [0, 1]):
        entry = log[index]
        receipts.append(dict(deepcopy(entry["response"]), reviewer=entry["reviewer"],
                             invocation=entry["invocation"]))
    apply_case(receipts, {"set": case.get("submit", {})})
    packet = REVIEWS["manifest"].encode("utf-8")
    if case.get("strip_lf"):
        packet = packet.removesuffix(b"\n")
    return context, packet, receipts


class H5GateTests(unittest.TestCase):
    def assert_rejected(self, case, validate, *args, **kwargs):
        with self.assertRaises(ValueError) as result:
            validate(*args, **kwargs)
        self.assertEqual(str(result.exception).partition(":")[0], case["error"])

    def assert_fields(self, actual, expected):
        for key, value in expected.items():
            self.assertEqual(actual[key], value, key)

    def test_historical_profile_arithmetic(self):
        expected = PROFILES["historical"]
        profile = profile_input(expected)
        report = checker().validate_profile(profile, vocab_size=128000, min_coverage=0.95)
        self.assertEqual(report["path_counts"], expected["path_counts"])
        self.assertEqual(report["event_count"], 154)
        self.assertEqual(report["logical_macs"], expected["logical_macs"])
        self.assertEqual(report["logits"]["projection_count"], 1)
        self.assert_fields(report["logits"]["head"], {"seq": 153, "m": 128000, "k": 2048, "n": 1, "path": "cpu"})
        self.assertEqual(report["conversions"], {
            "count": 1, "repeated_count": 0, "records": PROFILES["hmx"]["conversions"],
        })

        shapes = report["shapes"]
        keys = ("m", "k", "n", "path", "count")
        self.assertCountEqual([tuple(row[key] for key in keys) for row in shapes],
                              [tuple(row[:5]) for row in expected["shapes"]])
        wall = {(row["m"], row["k"]): row["wall_ns"] for row in shapes}
        for m, k, _, _, _, ms in expected["shapes"]:
            self.assertAlmostEqual(wall[m, k] / 1e6, ms, delta=0.0005, msg=f"{m}x{k}")

        hmx = report["hmx"]
        host, dsp = hmx["host"], hmx["dsp"]
        self.assertEqual(hmx["logical_macs"], expected["body_macs"])
        self.assert_fields(host, expected["host"])
        self.assert_fields(hmx["host_copy_by_kind"], expected["copy_bytes"])
        self.assert_fields(dsp, expected["dsp"])
        # Only disjoint buckets enter coverage. DSP timers are nested in wait;
        # a difference of durations is a residual, not measured DMA or bandwidth.
        ns = {
            "capture": report["total_ns"], "covered": report["covered_ns"],
            "unaccounted": report["unaccounted_ns"], "body": hmx["wall_ns"],
            "without_body": report["total_ns"] - hmx["wall_ns"],
            "ffn_including_swiglu": wall[7680, 2048] + wall[2048, 7680] + report["stages_ms"]["swiglu"] * 1e6,
            "copies": host["weight_copy_ns"] + host["input_copy_ns"] + host["output_copy_ns"],
            "rpc_wait": host["rpc_wait_ns"], "locked": dsp["locked_total_us"] * 1000,
            "rpc_residual": hmx["rpc_outside_dsp_ns"], "finite_check": host["finite_check_ns"],
            "epilogue": dsp["epilogue_us"] * 1000, "active": dsp["hmx_active_us"] * 1000,
            "issue": dsp["hmx_issue_us"] * 1000, "sync": dsp["hmx_sync_us"] * 1000,
        }
        for key, ms in expected["ms"].items():
            self.assertAlmostEqual(ns[key] / 1e6, ms, delta=0.0005, msg=key)
        self.assertAlmostEqual(report["coverage"] * 100, expected["coverage_pct"], delta=0.00005)
        self.assertAlmostEqual(report["tokens_per_s_256"], expected["capture_tokens_per_s"], delta=0.05)
        self.assertAlmostEqual(report["median_tokens_per_s_256"], expected["median_tokens_per_s"], delta=0.05)

    def test_schema_1_and_conversion_accounting(self):
        for case in PROFILES["other_valid"]:
            with self.subTest(case=case["case"]):
                profile = profile_input(case)
                records = deepcopy(profile["conversions"])
                report = checker().validate_profile(profile)
                self.assert_fields(report, case["expect"])
                self.assertEqual(report["conversions"], {
                    "count": len(records), "repeated_count": case.get("repeated_count", 0), "records": records,
                })

    def test_invalid_profiles(self):
        for case in PROFILES["invalid"]:
            with self.subTest(case=case["case"]):
                profile = profile_input(case)
                self.assert_rejected(case, checker().validate_profile, profile,
                                     min_coverage=case.get("min_coverage", 0.95))

    def test_graph_logical_and_physical_accounting(self):
        for case in TRACES["valid"]:
            with self.subTest(case=case["case"]):
                trace = apply_case(deepcopy(TRACES["trace"]), case)
                self.assert_fields(checker().validate_trace(trace), case["expect"])

    def test_invalid_graph_traces(self):
        for case in TRACES["invalid"]:
            with self.subTest(case=case["case"]):
                trace = apply_case(deepcopy(TRACES["trace"]), case)
                self.assert_rejected(case, checker().validate_trace, trace)

    def test_authenticated_review_pair(self):
        for case in REVIEWS["valid"]:
            with self.subTest(case=case["case"]):
                inputs = review_input(case)
                self.assertEqual(checker().validate_review(*inputs), case["receipt_ids"])

    def test_invalid_reviews(self):
        for case in REVIEWS["invalid"]:
            with self.subTest(case=case["case"]):
                inputs = review_input(case)
                self.assert_rejected(case, checker().validate_review, *inputs)


if __name__ == "__main__":
    unittest.main()

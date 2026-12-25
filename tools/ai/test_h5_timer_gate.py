#!/usr/bin/env python3
"""H5.2A.RED: python3 -B tools/ai/test_h5_timer_gate.py -v

Offline contract for h5_timer_gate.py. No fixture is a board observation.
* validate_active(record) reconciles software scopes, including staging syncs
  outside issue-to-drain. It cannot certify hardware busy cycles or throughput.
* validate_calibration(record) checks warm repeat sweeps, raw clock intervals,
  completion and work. Report costs per repeat; never split a tick over tiles.
* validate_transport(record) compares native durations, not timestamp origins.
  The four workloads and call-count control are separate from prefill timing.
* validate_route(record) checks requested/selected/reported placement against
  every completed projection, including the final CPU head.
* validate_baseline(evidence, comparison) joins submitted pairs against the
  independent run log, not against other claims. Revalidate raw calibration
  and routes; only method 14 has detailed host attribution. Endpoints of the
  timed prefill are the same in all three modes. Deltas are signed m14 - m6.

Counts, ticks, bytes, ns and reason prefixes are exact. Percentages are in
percentage points at the published precision. No portable result authenticates
hardware: evidence provenance and artifact verification belong to the runner.
"""

import json
import unittest
from copy import deepcopy
from pathlib import Path


HERE = Path(__file__).resolve().parent


def fixture(name):
    return json.loads((HERE / "fixtures" / "h5" / name).read_text(encoding="utf-8"))


TIMERS = fixture("timer_cases.json")
BASELINES = fixture("baseline_cases.json")
INVENTORY = [row for row in BASELINES["inventory"] for _ in range(row["count"])]


def checker():
    # Only the absent route is expected on RED. Never hide a broken import.
    if not (HERE / "h5_timer_gate.py").is_file():
        raise AssertionError("unsupported: tools/ai/h5_timer_gate.py missing")
    if __package__:
        from . import h5_timer_gate
    else:
        import h5_timer_gate
    return h5_timer_gate


def slot(record, path):
    parts = path.split(".")
    for part in parts[:-1]:
        record = record[int(part) if isinstance(record, list) else part]
    return record, int(parts[-1]) if isinstance(record, list) else parts[-1]


def apply_case(record, case):
    # Mutate existing fields only. Resolve every path before loading the checker.
    for path, value in case.get("set", {}).items():
        obj, key = slot(record, path)
        if isinstance(obj, dict) and key not in obj:
            raise KeyError(path)
        obj[key] = deepcopy(value)
    for path in case.get("drop", []):
        obj, key = slot(record, path)
        del obj[key]
    return record


def share(total, count, index):
    quotient, remainder = divmod(total, count)
    return quotient + (index < remainder)


def transport_input(case):
    # Expand compact synthetic totals into serial invocations. The two clocks
    # deliberately have unrelated origins. No generator totals reach the API.
    record = deepcopy(TIMERS["transport"]["record"])
    record["calibration"] = deepcopy(TIMERS["calibration"]["record"])
    host = 100_000_000_000
    dsp = case.get("dsp_origin", 10_000)
    for name, series in record["controls"].items():
        calls = record["controls"][name] = []
        count = series["count"]
        for seq in range(count):
            wait = share(series["wait_ns"], count, seq)
            elapsed = share(series["elapsed_us"], count, seq)
            locked = share(series["locked_us"], count, seq)
            mapping = 0 if name.startswith("reuse") else seq
            ranges = list(INVENTORY[mapping]["ranges"])
            if name == "no_payload":
                mapping, ranges = None, []
            calls.append({
                "seq": seq, "mapping": mapping, "ranges": ranges, "coherent": True,
                "status": "ok", "validated": True,
                "host": {"source": "CLOCK_MONOTONIC", "submit": host, "worker": host + 1000,
                         "return": host + wait, "cache_ns": None},
                "dsp": {"source": "HAP_perf_get_time_us", "entry": dsp, "exit": dsp + elapsed,
                        "wraps": 0, "acquire": dsp + 5 if locked else None,
                        "locked_start": dsp + 10 if locked else None,
                        "locked_end": dsp + 10 + locked if locked else None,
                        "release": dsp + 20 + locked if locked else None},
            })
            host += wait + 1000
            dsp += elapsed + 1
    return apply_case(record, case)


def route_input(mode):
    route = deepcopy(BASELINES["routes"][mode])
    body = route.pop("body")
    events = route["events"] = []
    n = 16 if mode == "cpu" else 256
    for row in INVENTORY:
        for _ in range(256 // n):
            events.append(dict(body, seq=len(events), completed_seq=len(events),
                               m=row["m"], k=row["k"], n=n, checked=row["m"] * n))
    events.append(dict(BASELINES["routes"]["cpu"]["body"], seq=len(events),
                       completed_seq=len(events), m=128000, k=2048, n=1, checked=128000))
    return route


def baseline_input(case):
    record = deepcopy(BASELINES["baseline"]["record"])
    evidence = record["evidence"]
    evidence["calibration"] = deepcopy(TIMERS["calibration"]["record"])
    for run in evidence["runs"]:
        run["settings"] = deepcopy(BASELINES["settings"])
        for sample in run["samples"]:
            sample["route"] = route_input(run["role"])
    apply_case(record, case)
    return evidence, record["comparison"]


class H5TimerGateTests(unittest.TestCase):
    def check_cases(self, group, api, prepare):
        for case in group["valid"] + group["invalid"]:
            with self.subTest(case=case["case"]):
                args = prepare(case)
                validate = getattr(checker(), api)
                if "error" in case:
                    with self.assertRaises(ValueError) as result:
                        validate(*args)
                    self.assertEqual(str(result.exception).partition(":")[0], case["error"])
                else:
                    report = validate(*args)
                    for key, value in case["expect"].items():
                        if key.endswith("_pct") and value is not None:
                            self.assertAlmostEqual(report[key], value, delta=0.0005, msg=key)
                        else:
                            self.assertEqual(report[key], value, key)

    def test_software_spans_not_hardware_activity(self):
        group = TIMERS["active"]
        self.check_cases(group, "validate_active",
                         lambda case: (apply_case(deepcopy(group["record"]), case),))

    def test_warm_calibration_sweeps_and_fences(self):
        group = TIMERS["calibration"]
        self.check_cases(group, "validate_calibration",
                         lambda case: (apply_case(deepcopy(group["record"]), case),))

    def test_native_rpc_durations_and_controls(self):
        self.check_cases(TIMERS["transport"], "validate_transport", lambda case: (transport_input(case),))

    def test_executed_routes(self):
        self.check_cases(BASELINES["route_cases"], "validate_route",
                         lambda case: (apply_case(route_input(case["mode"]), case),))

    def test_paired_prefill_evidence(self):
        self.check_cases(BASELINES["baseline"], "validate_baseline", baseline_input)


if __name__ == "__main__":
    unittest.main()

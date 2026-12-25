#!/usr/bin/env python3
"""H5.2J.RED: python3 -B tools/ai/test_h5_confirmation.py -v

Offline contract for h5_confirmation.py, on decoded records only:
* validate_case(series) checks one configuration against its fixture, actual
  execution and raw host endpoints. Summarize successful warm measurements
  only. No p95 below 100 observations. Times other than entered_ns are ns
  from session entry. Materialization AND CPU readiness must be in the wall.
* validate_executor_evidence(study) rechecks those same series, joins them
  to the independent launch log, ordered pairs, replay and artifact pins,
  compares the controls and derives the prospective disposition. Missing
  evidence is BLOCKED, a failed correctness check is FAIL, and an honest
  negative comparison is NO PROMOTION. Contradictions, including a false
  claim of a win, raise ValueError with the exact fixture reason.

Use midpoint medians, nearest-rank p95 of each metric (including per-run
rates), and gains in pair ID order. Percentile CI: Random(saved seed).choices
on whole pairs, n draws with replacement per resample; ranks 250 and 9750
of 10,000 medians. Compare thresholds BEFORE rounding. Test tolerance is
1e-8 in the displayed units, never applied to counts, bytes, ns or decisions.

All artifacts, controls, clocks, outcomes and enabled feature combinations
are synthetic. No result here authenticates a runner or hardware, approves
any dependency/variant, or changes the real decision from BLOCKED.
"""

import hashlib
import random
import statistics
import struct
import unittest
from copy import deepcopy
from pathlib import Path

if __package__:
    from . import test_h5_mapping as synthetic
else:
    import test_h5_mapping as synthetic


HERE = Path(__file__).resolve().parent
CASES = synthetic.fixture("confirmation_cases.json")
MISSING = "unsupported: tools/ai/h5_confirmation.py missing"
BASE = synthetic.BASELINE["settings"]
MS = 1_000_000


def digest(ids):
    return hashlib.sha256(struct.pack(f"<{len(ids)}I", *ids)).hexdigest()


def series(name, arm, n, axis, features=(), capacity=8192, quant="Q8_0", seed=BASE["seed"]):
    build, route, _ = CASES["arms"][arm]
    fixture = {k: deepcopy(BASE[k]) for k in CASES["pins"]}
    fixture.update(quant=quant, tokens=n, logical_batch=n, kv_format="fp32", context_capacity=capacity, seed=seed)
    if quant == "Q4_0":
        fixture.update(CASES["q4"])
    # Actual nonconstant IDs, not text, lengths or a digest substituted for IDs.
    rng = random.Random(fixture["seed"])
    # Keep 127999 outside the generated subset for single-ID corruption cases.
    fixture["input_ids"] = [rng.getrandbits(16) for _ in range(n)]
    fixture["teachers"] = [rng.getrandbits(16) for _ in range(128)]
    actual = deepcopy(fixture)
    if n < 128:
        route = "cpu"
    if route == "cpu":
        chunks = [min(16, n - i) for i in range(0, n, 16)]
    elif n == 513:
        chunks = [384, 129]  # The incumbent redistributes the final partial panel.
    else:
        chunks = [min(512, n - i) for i in range(0, n, 512)]
    actual.update(microbatches=chunks, ids_sha256=digest(actual["input_ids"]),
                  teachers_sha256=digest(actual["teachers"]))
    profile = arm in ("m14", "profile")
    if route in synthetic.BASELINE["routes"]:
        path = deepcopy(synthetic.BASELINE["routes"][route])
        if route == "cpu" and quant == "Q4_0":
            path["body"]["implementation"] = "cpu.q4_0"
    else:
        selected = CASES["routes"][route]
        path = dict(requested=selected, selected=selected, reported=selected, reason=None, profile_out=profile,
                    body=dict(device="cpu" if arm == "upstream_cpu" else "cdsp", implementation=selected, status=0))
    if n < 128:
        path.update(requested="auto", reason="below_hmx_threshold")
    path.update(features=list(features), debug_taps=False)
    config = dict(name=name, build=build, requested=path["requested"], axis=axis, features=list(features),
                  profiling=profile)
    record = deepcopy(CASES["series"])
    record.update(config=config, fixture=fixture, settings=actual, runs={})
    return record, path


def observe(group, index, order, ms, phase="warm", pair=None, first=20, decode=2000, failure=None):
    record, path = group
    cfg, settings = record["config"], record["settings"]
    run_id = f"{cfg['name']}:{index}"
    status = failure or "ok"
    run = dict(id=run_id, order=order, pair=pair, phase=phase, status=status,
               entered_ns=(100 * order + 1) * 1_000_000_000, timeout_ns=60_000_000_000,
               session=order + 1, close_rc=0, reset=dict(kv=0, shortconv=0, position=0, sampler=0),
               ids_sha256=settings["ids_sha256"], teachers_sha256=settings["teachers_sha256"],
               sensors=dict(CASES["sensors"]), route=deepcopy(path))
    build = cfg["build"]
    if build == "reference":
        image = BASE
    elif build == "candidate":
        image = CASES["candidate"]
    else:
        image = CASES["independent_builds"][build]
    run.update(host_sha256=image["host_sha256"], skeleton_sha256=image.get("skeleton_sha256"))
    if failure:
        run.update(rc=-110 if failure == "timeout" else -5, closed_ns=60_001_000_000 if failure == "timeout" else MS)
    else:
        start = 10 * MS
        end = start + round(ms * MS)
        sampling = end + 2 * MS
        run.update(rc=0, cached_tokens=0, evaluated_tokens=settings["tokens"],
                   setup_ns=dict(prompt=[0, MS], conversion=[MS, 3 * MS], pack=[3 * MS, 6 * MS],
                                 mapping=[6 * MS, start]),
                   wall_ns=[start, end], events_ns=dict(ids_ready=start, transfer=start + MS, publish=start + 2 * MS,
                       fence=end - 4 * MS, acquire=end - 3 * MS, handoff=end - 2 * MS, logits=end - MS,
                       commit=end - MS // 2, cpu_ready=end),
                   fence=dict(issued=7, completed=7, pending_writes=0, status=0),
                   output=dict(head="cpu", vectors=1, finite=True, checked=128000, committed_position=settings["tokens"]),
                   token_one_ns=[end, sampling], decoder="cpu", decoded_tokens=128,
                   decode_ns=[sampling, sampling + round(first * MS), sampling + round(decode * MS)],
                   closed_ns=sampling + round(decode * MS) + MS)
    record["runs"][str(index)] = run
    # The independent launcher records failures too, even without timing data.
    return dict(id=run_id, order=order, phase=phase, pair=pair, status=status)


def case_input(case):
    arm = case.get("arm", "winner")
    n = case.get("tokens", 256)
    axis = "tail" if n in CASES["tails"] else "primary"
    if arm == "m14":
        axis = "diagnostic"
    elif arm == "cpu":
        axis = "control"
    group = series(arm, arm, n, axis)
    observe(group, "cold", 0, 1800, "cold")
    observe(group, 0, 1, CASES["arms"][arm][2])
    return synthetic.apply_case(group[0], case)


def builds(record):
    ref = {k: BASE[k] for k in ("host_sha256", "skeleton_sha256", "target", "cpu", "optimize")}
    ref.update(CASES["reference"])
    candidate = dict(ref, **CASES["candidate"])
    record["reference_pin"] = deepcopy(ref)
    record["correctness"]["artifact"] = deepcopy(candidate)
    record["builds"] = dict(reference=ref, candidate=candidate)
    record["replay"]["revision"] = candidate["revision"]


def durations(case, count):
    # Compact recipes expand to actual wall endpoints. Neither the oracle
    # gains nor the names of the counterfactuals reach the benchmark checker.
    if "gains" in case:
        for i, gain in enumerate(case["gains"]):
            base = 1000 * (1 + i % 2)
            yield base, base * (100 - gain) / 100
        count -= len(case["gains"])
    for repetitions, baseline, candidate in case.get("blocks", []):
        for _ in range(repetitions):
            yield baseline, candidate
        count -= repetitions
    for _ in range(count):
        yield 1000, 900


def study_input(case):
    record = deepcopy(CASES["study"])
    builds(record)
    features = case.get("features", list(CASES["ablations"]))
    capacity = case.get("capacity", 8192)
    groups = {}
    costs = {}

    def add(name, arm, axis, n=256, enabled=(), quant="Q8_0"):
        seed = case.get("seed_override", {}).get(name, BASE["seed"])
        groups[name] = series(name, arm, n, axis, enabled, capacity, quant, seed)
        costs[name] = CASES["arms"][arm][2]

    def launch(name, i, ms=None, **options):
        log = record["launches"]
        log.append(observe(groups[name], i, len(log), costs[name] if ms is None else ms, **options))

    add("m6", "m6", "primary")
    add("winner", "winner", "primary", enabled=features)
    for name in ("cpu", "mapped", "batched", "fused", "backbone"):
        add(name, name, "control")
    add("m14", "m14", "diagnostic")
    add("profile", "profile", "diagnostic", enabled=features)
    for feature in features:
        name = "without_" + feature
        add(name, "winner", "ablation", enabled=[f for f in features if f != feature])
        costs[name] = case.get("ablation_ms", {}).get(feature, CASES["ablations"][feature])
        record["correctness"]["ablations"][feature] = "PASS"
    for n in CASES["sweep"] + CASES["tails"]:
        if n == 256:
            continue
        if n + 128 > capacity:
            record["unsupported"][str(n)] = "context_capacity_including_decode"
            continue
        for arm in ("m6", "winner"):
            add(f"{arm}_{n}", arm, "tail" if n in CASES["tails"] else "sweep", n,
                features if arm == "winner" and n >= 128 else ())
    for name in case.get("vendors", []):
        add(name, name, "independent")
    if case.get("q4"):
        add("q4_cpu", "cpu", "independent", quant="Q4_0")
        add("q4_geniex", "geniex", "independent", quant="Q4_0")
        costs.update(q4_cpu=1100, q4_geniex=500)

    # A build's five unscored warmups precede the randomized trials. The
    # schedules and per-session entry/exit stamps are distinct evidence.
    warmed = set()
    for name, (entry, _) in groups.items():
        build = entry["config"]["build"]
        if build not in warmed:
            warmed.add(build)
            if build not in record["builds"]:
                record["builds"][build] = deepcopy(CASES["independent_builds"][build])
            launch(name, "cold", 1800, phase="cold")
            count = case.get("candidate_warmups", 5) if build == "candidate" else 5
            for i in range(count):
                launch(name, f"warmup_{i}", 1500, phase="warmup")
    rng = random.Random(record["order_seed"])
    for i, (baseline, candidate) in enumerate(durations(case, case.get("observations", 100))):
        pair = None
        arms = ["m6", "winner"]
        if i < case.get("pairs", 30):
            pair = i
            record["pairs"].append(dict(id=i, m6=f"m6:{i}", winner=f"winner:{i}"))
            if rng.getrandbits(1) and not case.get("fixed_order"):
                arms.reverse()
        for arm in arms:
            if arm == "m6":
                launch(arm, i, baseline, pair=pair)
            else:
                first, decode = case.get("decode_ms", [20, 2000])
                if i < case.get("decode_spikes", 0):
                    decode = 2400
                launch(arm, i, candidate, pair=pair, first=first, decode=decode)
    for name, (entry, _) in groups.items():
        cfg = entry["config"]
        if cfg["axis"] == "primary":
            continue
        n = entry["fixture"]["tokens"]
        if n in (64, 128):
            count = case.get("short_observations", 100) if n == 128 else 100
            for i in range(count):
                ms = 200
                if name == "winner_64":
                    ms = case.get("short_ms", 200)
                    if i < case.get("short_spikes", 0):
                        ms = 300
                launch(name, i, ms)
        else:
            failure = case.get("ablation_failure") if name == "without_E" else None
            launch(name, 0, failure=failure)
    record["series"] = {name: entry for name, (entry, _) in groups.items()}
    record["replay"]["modes"] = list(groups)
    return synthetic.apply_case(record, case)


def resampled_interval(gains, seed):
    # Independent order-statistic oracle on known fixture gains, not on
    # reported times/intervals. Each draw preserves one matched pair.
    rng = random.Random(seed)
    medians = sorted(statistics.median(rng.choices(gains, k=len(gains))) for _ in range(10_000))
    return [medians[249], medians[9749]]


class H5ConfirmationTests(unittest.TestCase):
    def test_masked_regression_and_inconclusive_gain_witnesses(self):
        cases = {c["case"]: c for c in CASES["decision"]["valid"]}
        hidden = study_input(cases["short_p95_regression_despite_faster_aggregate"])

        def times(arm):
            runs = hidden["series"][arm + "_64"]["runs"].values()
            return sorted(r["wall_ns"][1] - r["wall_ns"][0] for r in runs)

        baseline, winner = times("m6"), times("winner")
        self.assertLess(sum(winner), sum(baseline))
        self.assertGreater(winner[94], 1.05 * baseline[94])
        uncertain = cases["positive_median_but_interval_crosses_zero"]
        gains = [100 * (b - c) / b for b, c in durations(uncertain, 30)]
        self.assertGreater(statistics.median(gains), 5)
        self.assertEqual(resampled_interval(gains, CASES["study"]["bootstrap"]["seed"]), [-5, 10])

    def assert_value(self, actual, expected, key):
        if type(expected) is float:
            self.assertIn(type(actual), (float, int), key)
            self.assertAlmostEqual(actual, expected, delta=1e-8, msg=key)
        elif isinstance(expected, dict):
            self.assertEqual(actual.keys(), expected.keys(), key)
            for k, v in expected.items():
                self.assert_value(actual[k], v, f"{key}.{k}")
        elif isinstance(expected, list):
            self.assertIsInstance(actual, list, key)
            self.assertEqual(len(actual), len(expected), key)
            for i, value in enumerate(expected):
                self.assert_value(actual[i], value, f"{key}.{i}")
        else:
            self.assertIs(type(actual), type(expected), key)
            self.assertEqual(actual, expected, key)

    def check_cases(self, group, api="validate_executor_evidence", prepare=study_input):
        validate = None
        if (HERE / "h5_confirmation.py").is_file():
            if __package__:
                from . import h5_confirmation
            else:
                import h5_confirmation
            validate = getattr(h5_confirmation, api)
        for case in group["valid"] + group["invalid"]:
            with self.subTest(case=case["case"]):
                record = prepare(case)
                if validate is None:
                    continue  # Resolve every path, including the last mutation, before RED.
                if "error" in case:
                    with self.assertRaises(ValueError) as result:
                        validate(record)
                    self.assertEqual(str(result.exception), case["error"])
                else:
                    expected = dict(case["expect"])
                    if api == "validate_executor_evidence":
                        expected.update(CASES["safety"])
                    if "gains" in case:
                        expected["paired_gain_pct"] = case["gains"]
                        expected["ci95_pct"] = resampled_interval(case["gains"], record["bootstrap"]["seed"])
                    report = validate(record)
                    for key, value in expected.items():
                        self.assert_value(report[key], value, key)
        if validate is None:
            self.fail(MISSING)

    def test_matched_inputs_routes_and_state(self):
        self.check_cases(CASES["matching"], "validate_case", case_input)

    def test_complete_wall_and_sensors(self):
        self.check_cases(CASES["timing"], "validate_case", case_input)

    def test_replay_controls_and_ablations(self):
        self.check_cases(CASES["controls"])

    def test_launch_log_sampling_statistics_and_resources(self):
        self.check_cases(CASES["sampling"])

    def test_decisions_without_authorization(self):
        self.check_cases(CASES["decision"])


if __name__ == "__main__":
    unittest.main()

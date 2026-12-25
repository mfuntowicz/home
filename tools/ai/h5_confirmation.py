"""Offline H5.2J confirmation. A synthetic disposition is never a hardware decision."""

import hashlib
import random
import re
import struct
from collections import Counter, defaultdict
from fractions import Fraction
from math import isfinite
from statistics import median

if __package__:
    from .h5_mapping import (_MODEL, _array, _checked, _expect, _identical, _record, _require,
                             _same, _text, _uint)
    from .h5_session import _MIN, _panels
    from .h5_timer_gate import _ABI, _ROUTES, _WORKLOAD
else:
    from h5_mapping import (_MODEL, _array, _checked, _expect, _identical, _record, _require,
                            _same, _text, _uint)
    from h5_session import _MIN, _panels
    from h5_timer_gate import _ABI, _ROUTES, _WORKLOAD


__all__ = ["validate_case", "validate_executor_evidence"]

_MS = 1_000_000
_DECODE = _WORKLOAD["decode_tokens"]
_PRIMARY = dict(baseline="m6", candidate="winner", tokens=256, quant="Q8_0", metric="fenced_wall")
_MODELS = {
    "Q8_0": _MODEL,
    "Q4_0": dict(model_sha256="6d2273a383b92dd7c5db0eb4c8dfeae13e805b485a6621c4b391ae179c2b5f28",
                 model_bytes=1_000_000_000),
}
_CONTROLS = ("cpu", "m6", "mapped", "batched", "fused", "backbone", "winner")
_DIAGNOSTICS = {"m14": "m6", "profile": "winner"}
_INDEPENDENT = ("upstream_cpu", "upstream_hexagon", "geniex", "q4_cpu", "q4_geniex")
_PATHS = {
    **_ROUTES, "mapped": "mapped-individual", "batched": "batched-plan", "fused": "fused-ffn",
    "backbone": "integrated-backbone", "winner": "integrated-backbone", "profile": "integrated-backbone",
    "upstream_cpu": "upstream-cpu", "upstream_hexagon": "upstream-hexagon", "geniex": "geniex",
}
_SWEEP = (64, 128, 256, 384, 512, 1024, 2048, 4096)
_TAILS = (127, 129, 513)
_SHORT = (64, 128)
_RESET = dict(kv=0, shortconv=0, position=0, sampler=0)
_SENSORS = {"temperature_mc", "fan_pwm", "fan_rpm", "dsp_clock_hz", "power_mw"}
_SETUP = ("prompt", "conversion", "pack", "mapping")
_EVENTS = ("ids_ready", "transfer", "publish", "fence", "acquire", "handoff", "logits", "commit", "cpu_ready")
_METRICS = ("p50_ms", "p95_ms", "p50_tok_s", "p95_tok_s")
_REQUIRED_CHECKS = {"logits", "state", "decode_128", "finite", "guards", "recovery"}
_BUDGETS = {"peak_pss_bytes": "peak_pss_bytes", "device_bytes": "device_bytes",
            "scratch_bytes": "scratch_high_water_bytes", "growth_bytes": "growth_bytes"}


def _names(values, reason):
    _array(values, reason)
    _require(all(_text(v) for v in values) and len(set(values)) == len(values), reason)
    return values


def _digest(ids, count):
    _require(len(_array(ids, "InputMismatch")) == count, "InputMismatch")
    _require(all(type(i) is int and 0 <= i < 128000 for i in ids), "InputMismatch")
    return hashlib.sha256(struct.pack(f"<{count}I", *ids)).hexdigest()


def _inputs(series, quant):
    fixture = _record(series.get("fixture"), "WorkloadMismatch")
    actual = _record(series.get("settings"), "WorkloadMismatch")
    n = _uint(fixture.get("tokens"), 32, positive=True, reason="WorkloadMismatch")
    capacity = _uint(fixture.get("context_capacity"), 32, reason="WorkloadMismatch")
    _require(n + _DECODE <= capacity, "WorkloadMismatch")
    workload = dict(tokens=n, logical_batch=n, context_capacity=capacity, kv_format="fp32",
                    sequences=1, decode_tokens=_DECODE)
    for settings in (fixture, actual):
        _expect(settings, {"quant": quant}, "QuantizationMismatch")
        _expect(settings, _MODELS[quant], "ModelMismatch")
        _expect(settings, {"board": "synthetic-v75"}, "BoardMismatch")
        _expect(settings, {"phase": "input_ids_to_fenced_logits_and_state"}, "TimingBoundary")
        _expect(settings, {"threads": _WORKLOAD["threads"], "affinity": [0, 1, 2, 3]}, "AffinityMismatch")
        _expect(settings, {"thermal_regime": "nominal"}, "ThermalMismatch")
        _expect(settings, {"power_policy": "board_default"}, "PowerPolicy")
        _expect(settings, {"cached_tokens": 0}, "PromptCacheHit")
        _expect(settings, {"logits": "last"}, "OutputPolicy")
        _expect(settings, workload, "WorkloadMismatch")
    seed = _uint(fixture.get("seed"), reason="InputMismatch")
    _expect(actual, {"seed": seed}, "InputMismatch")
    for field, key, count in (("input_ids", "ids_sha256", n), ("teachers", "teachers_sha256", _DECODE)):
        digest = _digest(fixture.get(field), count)
        _expect(actual, {field: fixture[field], key: digest}, "InputMismatch")
    return actual


def _configuration(series):
    cfg = _record(series.get("config"), "RouteMismatch")
    name = cfg.get("name")
    _require(_text(name), "RouteMismatch")
    quant = "Q4_0" if name in ("q4_cpu", "q4_geniex") else "Q8_0"
    settings = _inputs(series, quant)
    n = settings["tokens"]
    if name.startswith("without_") or name == f"winner_{n}":
        arm = "winner"
    elif name == f"m6_{n}":
        arm = "m6"
    else:
        arm = name[3:] if quant == "Q4_0" else name
    _require(arm in _PATHS, "RouteMismatch")
    if arm in _ROUTES:
        build = "reference"
    elif arm in _INDEPENDENT:
        build = "geniex" if arm == "geniex" else "upstream"
    else:
        build = "candidate"
    reason = "ReferenceMismatch" if build == "reference" else "CorrectnessArtifact"
    _require(cfg.get("build") == build, "DiagnosticMismatch" if arm in _DIAGNOSTICS else reason)
    profile = arm in _DIAGNOSTICS
    _require(cfg.get("profiling") is profile and (cfg.get("axis") == "diagnostic") is profile,
             "ProfileContamination")
    selected = "cpu" if n < _MIN else _PATHS[arm]
    requested = "auto" if n < _MIN else selected
    _require(cfg.get("requested") == requested, "RouteMismatch")
    features = _names(cfg.get("features"), "FeatureMismatch")
    _require(not features or (arm in ("winner", "profile") and n >= _MIN), "FeatureMismatch")
    if selected == "cpu":
        chunks = [min(16, n - i) for i in range(0, n, 16)]
    else:
        chunks = list(_panels(n))
    _expect(settings, {"microbatches": chunks}, "MicrobatchMismatch")
    if selected in _ABI:
        body = dict(_ABI[selected], status=0, unlock_rc=None if selected == "cpu" else 0)
        if quant == "Q4_0":
            body["implementation"] = "cpu.q4_0"
    else:
        body = dict(implementation=selected, device="cpu" if arm == "upstream_cpu" else "cdsp", status=0)
    route = dict(requested=requested, selected=selected, reported=selected,
                 reason="below_hmx_threshold" if n < _MIN else None)
    return cfg, settings, route, body


def _provenance(run, cfg, route, body):
    actual = _record(run.get("route"), "MissingProvenance")
    _expect(actual, route, "RouteMismatch")
    _require(actual.get("profile_out") is cfg["profiling"] and actual.get("debug_taps") is False,
             "ProfileContamination")
    _require(actual.get("features") == cfg["features"], "FeatureMismatch")
    observed = _record(actual.get("body"), "MissingProvenance")
    _require(observed.get("device") == body["device"] and observed.get("implementation") == body["implementation"],
             "RouteMismatch")
    _require(_identical(observed, body), "MethodMismatch" if body.get("method") else "RouteMismatch")


def _regime(series):
    _require(_identical(series.get("clock"), dict(source="CLOCK_MONOTONIC", unit="ns")), "ClockDomain")
    _require(_same(series.get("dropped_events"), 0), "DroppedEvents")
    safeguards = dict(forced_clocks=False, cooling_enabled=True, thermal_protection=True)
    _require(_identical(series.get("safeguards"), safeguards), "UnsafeRegime")
    band = _array(series.get("nominal_temperature_mc"), "ThermalMismatch")
    _require(len(band) == 2 and all(type(t) is int for t in band) and 30000 <= band[0] <= band[1] <= 65000,
             "ThermalMismatch")
    unavailable = _names(series.get("unavailable"), "UnsupportedSensor")
    _require(set(unavailable) <= _SENSORS, "UnsupportedSensor")
    return band, unavailable


def _telemetry(run, band, unavailable):
    sensors = _record(run.get("sensors"), "MissingTelemetry", _SENSORS)
    for name, value in sensors.items():
        if name in unavailable:
            _require(value is None, "UnsupportedSensor")
        else:
            _uint(value, positive=name in ("power_mw", "dsp_clock_hz"), reason="MissingTelemetry")
    temp = sensors["temperature_mc"]
    _require(temp is None or band[0] <= temp <= band[1], "ThermalMismatch")
    return sensors["power_mw"]


def _span(value, reason):
    _require(len(_array(value, reason)) == 2, reason)
    start, end = (_uint(t, reason="RawInterval") for t in value)
    _require(start < end, reason)
    return start, end


def _wall(run):
    start, end = _span(run.get("wall_ns"), "RawInterval")
    stamps = _record(run.get("events_ns"), "TimingBoundary", set(_EVENTS))
    for t in stamps.values():
        _uint(t, reason="RawInterval")
    _require(start == stamps["ids_ready"] and end == stamps["cpu_ready"], "TimingBoundary")
    fence = _record(run.get("fence"), "CompletionFence")
    issued = _uint(fence.get("issued"), positive=True, reason="CompletionFence")
    _expect(fence, dict(completed=issued, pending_writes=0, status=0), "CompletionFence")
    _require(start <= stamps["fence"] <= end, "CompletionFence")
    # These are ordered completion markers, not additive DSP execution times.
    previous = start
    for event in _EVENTS:
        _require(stamps[event] >= previous, "TimingBoundary")
        previous = stamps[event]
    return start, end


def _timing(run, n):
    _expect(run, {"cached_tokens": 0}, "PromptCacheHit")
    _expect(run, {"evaluated_tokens": n}, "EvaluatedTokens")
    output = _record(run.get("output"), "OutputPolicy")
    _expect(output, dict(head="cpu", vectors=1, finite=True, checked=128000), "OutputPolicy")
    _expect(output, {"committed_position": n}, "StateHandoff")
    start, end = _wall(run)
    setup = _record(run.get("setup_ns"), "SetupTiming", set(_SETUP))
    times = {"warm": end - start}
    previous = 0
    for field in _SETUP:
        begin, finish = _span(setup[field], "SetupTiming")
        _require(previous <= begin and finish <= start, "SetupTiming")
        previous = finish
        times[field] = finish - begin
    sample, sampled = _span(run.get("token_one_ns"), "SamplingBoundary")
    _require(sample >= end, "SamplingBoundary")
    times["token_one"] = sampled - sample
    _expect(run, dict(decoder="cpu", decoded_tokens=_DECODE), "DecodeTiming")
    decode = _array(run.get("decode_ns"), "DecodeTiming")
    _require(len(decode) == 3, "DecodeTiming")
    begin, first, finish = (_uint(t, reason="RawInterval") for t in decode)
    _require(sampled <= begin < first < finish, "DecodeTiming")
    _require(run["closed_ns"] >= finish, "SessionTeardown")
    times.update(first_decode=first - begin, decode_128=finish - begin)
    return times


def _session(run):
    _require(run.get("phase") in ("cold", "warmup", "warm"), "RunPhase")
    _require(_identical(run.get("reset"), _RESET), "StaleState")
    timeout = _uint(run.get("timeout_ns"), positive=True, reason="MissingTimeout")
    closed = _uint(run.get("closed_ns"), positive=True, reason="SessionTeardown")
    _expect(run, {"close_rc": 0}, "SessionTeardown")
    rc = run.get("rc")
    status = run.get("status")
    _require(type(rc) is int and status in ("ok", "failed", "timeout"), "OutcomeMismatch")
    if status == "ok":
        _require(rc == 0, "OutcomeMismatch")
        _require(closed <= timeout, "DeadlineExceeded")
    else:
        _require(rc != 0 and (rc == -110) == (status == "timeout") and "wall_ns" not in run, "OutcomeMismatch")
        _require(status != "timeout" or closed >= timeout, "OutcomeMismatch")


def _chronology(ordered):
    sessions = set()
    previous = 0
    for run in ordered:
        session = _uint(run.get("session"), positive=True, reason="SessionTeardown")
        _require(session not in sessions, "SessionTeardown")
        sessions.add(session)
        entered = _uint(run.get("entered_ns"), reason="RawInterval")
        _require(entered >= previous, "ConcurrentRuns")
        previous = _checked(entered + _uint(run.get("closed_ns"), positive=True, reason="SessionTeardown"))


def _percentiles(values):
    if not values:
        return None, None
    values.sort()
    n = len(values)
    # Keep midpoint durations exact, including a half nanosecond, until reporting.
    low, high = values[(n - 1) // 2], values[n // 2]
    middle = low if low == high else Fraction(low + high, 2)
    return middle, values[(95 * n - 1) // 100] if n >= 100 else None


def _ms(value):
    return None if value is None else float(value / _MS)


def _sha(value):
    return _text(value) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _series(series, builds=None):
    _record(series, "EvidenceMismatch")
    _require(series.get("kind") == "synthetic", "MissingBoardTraffic")
    _require(series.get("schema") == "h5.2j.series.v1", "EvidenceMismatch")
    band, unavailable = _regime(series)
    cfg, settings, route, body = _configuration(series)
    n, build = settings["tokens"], cfg["build"]
    runs = _record(series.get("runs"), "LaunchMismatch")
    image = builds.get(build) if builds is not None else None
    artifact_error = "ReferenceMismatch" if build == "reference" else "CorrectnessArtifact"
    if builds is not None:
        _require(image is not None, artifact_error)
    else:
        order = {}
        for run in runs.values():
            key = _uint(_record(run, "LaunchMismatch").get("order"), reason="OrderMismatch")
            _require(key not in order, "OrderMismatch")
            order[key] = run
        _chronology(order[i] for i in sorted(order))
    ids = {key: settings[key] for key in ("ids_sha256", "teachers_sha256")}
    samples = defaultdict(list)
    cold, power = [], []
    for index, run in runs.items():
        _require(run.get("id") == f"{cfg['name']}:{index}", "LaunchMismatch")
        _session(run)
        _expect(run, ids, "InputMismatch")
        _provenance(run, cfg, route, body)
        if image is None:  # A single series pins the loaded binaries across its own trials.
            _require(_sha(run.get("host_sha256")) and
                     (build in ("upstream", "geniex") or _sha(run.get("skeleton_sha256"))), artifact_error)
            image = run
        _expect(run, dict(host_sha256=image["host_sha256"], skeleton_sha256=image.get("skeleton_sha256")),
                artifact_error)
        watts_milli = _telemetry(run, band, unavailable)
        if run["status"] != "ok":
            continue
        times = _timing(run, n)
        if run["phase"] == "cold":
            cold.append(times["warm"])
        elif run["phase"] == "warm":
            for field, value in times.items():
                samples[field].append(value)
            if watts_milli is not None:
                power.append(watts_milli)
    stats = {field: _percentiles(samples[field]) for field in ("warm", "first_decode", "decode_128")}
    p50, p95 = stats["warm"]
    rates = sorted(n * 1_000_000_000 / elapsed for elapsed in samples["warm"])
    breakdown = {field: _ms(median(samples[field])) if samples[field] else None for field in (*_SETUP, "token_one")}
    breakdown.update(cold=_ms(median(cold)) if cold else None)
    breakdown.update({key: _ms(value[0]) for key, value in stats.items()})
    report = dict(tokens=n, executed=route["selected"], reason=route["reason"], profiling=cfg["profiling"],
                  microbatches=settings["microbatches"], warm_observations=len(rates), cold_observations=len(cold),
                  p50_ms=_ms(p50), p95_ms=_ms(p95), p50_tok_s=median(rates) if rates else None,
                  p95_tok_s=rates[(95 * len(rates) - 1) // 100] if len(rates) >= 100 else None,
                  breakdown_ms=breakdown, unavailable=unavailable, power_mw=median(power) if power else None)
    return report, stats


def validate_case(series):
    """Check every trial, including cold, unscored and unsuccessful launches."""
    return _series(series)[0]


def _safety(study):
    _record(study, "EvidenceMismatch")
    _require(study.get("kind") == "synthetic", "MissingBoardTraffic")
    _require(study.get("schema") == "h5.2j.confirmation.v1", "EvidenceMismatch")
    _expect(study, dict(measured_speedup=None, board_traffic=None), "SyntheticBoardClaim")
    _expect(study, dict(decision="BLOCKED", promoted=False, change_defaults=False), "PromotionForbidden")
    _expect(study, dict(home_actions=False), "HomeActionForbidden")
    _require(_identical(study.get("h4"), dict(text="open", voice="open")), "H4ClosureForbidden")
    _require(_identical(study.get("primary"), _PRIMARY), "PrimaryMismatch")


def _builds(study, correctness):
    builds = _record(study.get("builds"), "ReferenceMismatch")
    reference = _record(builds.get("reference"), "ReferenceMismatch")
    candidate = _record(builds.get("candidate"), "CorrectnessArtifact")
    _require(_identical(reference, study.get("reference_pin")), "ReferenceMismatch")
    _require(_identical(candidate, correctness.get("artifact")), "CorrectnessArtifact")
    for name, image in builds.items():
        reason = "ReferenceMismatch" if name == "reference" else "CorrectnessArtifact"
        _record(image, reason)
        revision = image.get("revision")
        _require(_text(revision) and re.fullmatch(r"[0-9a-f]{40}", revision), reason)
        _require(image.get("dirty") is False and _sha(image.get("host_sha256")), reason)
        _uint(image.get("binary_bytes"), positive=True, reason=reason)
        _expect(image, {k: _WORKLOAD[k] for k in ("target", "cpu")}, reason)
        if name in ("reference", "candidate"):
            _require(_sha(image.get("skeleton_sha256")) and image.get("optimize") == _WORKLOAD["optimize"], reason)
            for key in ("zig", "sdk", "fastrpc", "dsp_image"):
                _require(_text(image.get(key)) and image[key] == reference.get(key), reason)
    return builds


def _replay(study, groups, revision):
    replay = _record(study.get("replay"), "ReplayContract")
    _expect(replay, dict(clean_checkout=True, checked_in=True, revision=revision, teardown="between_modes"),
            "ReplayContract")
    runner = replay.get("runner")
    _require(_text(runner) and not runner.startswith(("/", "-")) and ".." not in runner.split("/") and
             _sha(replay.get("runner_sha256")), "ReplayContract")
    _require(replay.get("argv") == ["python3", "-B", runner, "--manifest", "study.json"], "ReplayContract")
    _require(set(_names(replay.get("reset"), "ReplayContract")) == _RESET.keys(), "ReplayContract")
    _require(set(_names(replay.get("modes"), "ReplayCoverage")) == groups.keys(), "ReplayCoverage")


def _coverage(study):
    groups = _record(study.get("series"), "MissingControl")
    _require(set(_CONTROLS) | _DIAGNOSTICS.keys() <= groups.keys(), "MissingControl")
    for name, group in groups.items():
        _record(group, "MissingControl")
        cfg = _record(group.get("config"), "RouteMismatch")
        _require(cfg.get("name") == name, "RouteMismatch")
        _record(group.get("fixture"), "WorkloadMismatch")
    features = _names(groups["winner"]["config"].get("features"), "FeatureMismatch")
    capacity = _uint(groups["m6"]["fixture"].get("context_capacity"), 32, reason="WorkloadMismatch")
    expected = set()

    def check(name, axis, n, enabled, reason):
        _require(name in groups, reason)
        group = groups[name]
        cfg = group["config"]
        _require(cfg.get("axis") == axis and _same(group["fixture"].get("tokens"), n), reason)
        _require(cfg.get("features") == enabled, reason)
        _require(_same(group["fixture"].get("context_capacity"), capacity), "WorkloadMismatch")
        expected.add(name)

    for name in _CONTROLS:
        primary = name in ("m6", "winner")
        check(name, "primary" if primary else "control", 256, features if name == "winner" else [],
              "PrimaryMismatch" if primary else "MissingControl")
    for name, plain in _DIAGNOSTICS.items():
        check(name, "diagnostic", 256, groups[plain]["config"]["features"], "DiagnosticMismatch")
    for feature in features:
        name = "without_" + feature
        _require(name in groups, "MissingAblation")
        check(name, "ablation", 256, [f for f in features if f != feature], "AblationMismatch")
    unsupported = {}
    for axis, counts, reason in (("sweep", _SWEEP, "SweepCoverage"), ("tail", _TAILS, "TailCoverage")):
        for n in counts:
            if n == 256:
                continue
            if n + _DECODE > capacity:
                unsupported[str(n)] = "context_capacity_including_decode"
                continue
            check(f"m6_{n}", axis, n, [], reason)
            check(f"winner_{n}", axis, n, features if n >= _MIN else [], reason)
    _require(study.get("unsupported") == unsupported, "SweepCoverage")
    for name in _INDEPENDENT:
        if name in groups:
            check(name, "independent", 256, [], "MissingControl")
    _require(expected == groups.keys(), "SweepCoverage")
    return groups, features, unsupported


def _launches(study, groups):
    # The independent launcher must retain a one-to-one outcome even for a
    # timeout that never produced a fenced duration.
    runs = {}
    for name, group in groups.items():
        for key, run in _record(group.get("runs"), "LaunchMismatch").items():
            run_id = f"{name}:{key}"
            _require(_record(run, "LaunchMismatch").get("id") == run_id and run_id not in runs, "LaunchMismatch")
            runs[run_id] = run
    launches = _array(study.get("launches"), "LaunchMismatch")
    _require(len(launches) >= len(runs), "LaunchMismatch")
    seen, started = set(), set()
    warmups = Counter()
    failures, timeouts = [], []
    for order, launch in enumerate(launches):
        run_id = _record(launch, "LaunchMismatch").get("id")
        _require(_text(run_id) and run_id not in seen, "LaunchMismatch")
        seen.add(run_id)
        status = launch.get("status")
        if run_id not in runs:
            raise ValueError({"timeout": "MissingTimeout", "failed": "MissingFailure"}.get(status, "LaunchMismatch"))
        run = runs[run_id]
        _require(_same(launch.get("order"), order) and _same(run.get("order"), order), "OrderMismatch")
        _require(status == run.get("status"), "OutcomeMismatch")
        _require(launch.get("phase") == run.get("phase"), "RunPhase")
        _require("pair" in launch and "pair" in run and _same(launch["pair"], run["pair"]), "PairMismatch")
        if status == "timeout":
            timeouts.append(run_id)
        elif status == "failed":
            failures.append(run_id)
        build = groups[run_id.split(":", 1)[0]]["config"].get("build")
        _require(_text(build), "CorrectnessArtifact")
        if run.get("phase") == "warm":
            started.add(build)
        else:
            _require(build not in started, "OrderMismatch")
            if run.get("phase") == "warmup" and status == "ok":
                warmups[build] += 1
    _chronology(runs[launch["id"]] for launch in launches)
    return runs, warmups, failures, timeouts


def _elapsed(run):
    return run["wall_ns"][1] - run["wall_ns"][0]


def _pairs(study, runs):
    pairs = {}
    for pair in _array(study.get("pairs"), "PairMismatch"):
        key = _uint(_record(pair, "PairMismatch").get("id"), reason="PairMismatch")
        _require(key not in pairs, "DuplicatePair")
        pairs[key] = pair
    _require(sum(r["pair"] is not None for r in runs.values()) == 2 * len(pairs), "PairMismatch")
    rng = random.Random(_uint(study.get("order_seed"), reason="OrderMismatch"))
    previous = -1
    gains = []
    for key in sorted(pairs):
        pair = pairs[key]
        matched = []
        for arm in ("m6", "winner"):
            run_id = pair.get(arm)
            _require(_text(run_id) and run_id.startswith(arm + ":") and run_id in runs, "PairMismatch")
            run = runs[run_id]
            _require(_same(run["pair"], key) and run["phase"] == "warm", "PairMismatch")
            matched.append(run)
        base, winner = matched
        first, second = (winner, base) if rng.getrandbits(1) else (base, winner)
        _require(previous < first["order"] and second["order"] == first["order"] + 1, "OrderMismatch")
        previous = second["order"]
        if base["status"] == winner["status"] == "ok":
            old = _elapsed(base)
            gains.append(Fraction(100 * (old - _elapsed(winner)), old))
    return gains


def _interval(gains, bootstrap):
    _record(bootstrap, "BootstrapContract", {"unit", "sides", "confidence", "resamples", "seed"})
    _expect(bootstrap, dict(unit="pair", sides=2, confidence=0.95, resamples=10000), "BootstrapContract")
    rng = random.Random(_uint(bootstrap["seed"], reason="BootstrapContract"))
    if not gains:
        return None
    if all(g == gains[0] for g in gains):
        return [gains[0], gains[0]]
    # Draw in pair ID order. Ranks keep sorting cheap without rounding a
    # near-zero midpoint or changing which two observations form it.
    values = sorted(set(gains))
    rank = {v: i for i, v in enumerate(values)}
    population = [rank[g] for g in gains]
    n = len(population)
    medians = []
    for _ in range(bootstrap["resamples"]):
        draw = rng.choices(population, k=n)
        draw.sort()
        left, right = draw[(n - 1) // 2], draw[n // 2]
        medians.append(values[left] if left == right else (values[left] + values[right]) / 2)
    medians.sort()
    return [medians[249], medians[9749]]


def _resources(record, report, build):
    pss = _array(_record(record, "PssAccounting").get("pss_bytes"), "PssAccounting")
    _require(len(pss) == 3, "PssAccounting")
    before, peak, after = (_uint(x, positive=True, reason="PssAccounting") for x in pss)
    _require(peak >= max(before, after), "PssAccounting")
    mapped = _record(record.get("mapped"), "SharedPageAccounting")
    device = _record(record.get("device"), "SharedPageAccounting")
    for domain in (mapped, device):
        for allocation, size in domain.items():
            _require(_text(allocation), "SharedPageAccounting")
            _uint(size, positive=True, reason="SharedPageAccounting")
    for allocation in mapped.keys() & device.keys():
        _require(mapped[allocation] == device[allocation], "SharedPageAccounting")
    mapped_bytes, device_bytes = _checked(sum(mapped.values())), _checked(sum(device.values()))
    unique = _checked(device_bytes + sum(size for key, size in mapped.items() if key not in device))
    scratch = _uint(record.get("scratch_high_water_bytes"), reason="ScratchAccounting")
    _require(scratch <= device.get("vtcm", 0), "ScratchAccounting")
    _uint(record.get("duplicate_packed_bytes"), reason="SharedPageAccounting")
    return dict(peak_pss_bytes=peak, mapped_bytes=mapped_bytes, device_bytes=device_bytes,
                unique_allocation_bytes=unique, scratch_high_water_bytes=scratch, growth_bytes=after - before,
                pack_ms=report["breakdown_ms"]["pack"], binary_bytes=build["binary_bytes"], power_mw=report["power_mw"])


def _regression(old, new):
    return None if old is None or new is None else Fraction(100 * (new - old), old)


def _diagnostics(study, groups, reports, runs):
    matches = _record(study.get("diagnostics"), "DiagnosticMismatch", _DIAGNOSTICS.keys())
    costs = {}
    for name, plain in _DIAGNOSTICS.items():
        run_id = matches[name]
        _require(_text(run_id) and run_id.startswith(plain + ":") and run_id in runs, "DiagnosticMismatch")
        run = runs[run_id]
        _require(run["phase"] == "warm" and run["status"] == "ok", "DiagnosticMismatch")
        _require(_identical(groups[name]["fixture"], groups[plain]["fixture"]), "DiagnosticMismatch")
        _require(reports[name]["warm_observations"] == 1, "DiagnosticMismatch")
        costs[name] = reports[name]["p50_ms"] - _ms(_elapsed(run))
    return costs


def _limits(study):
    limits = _record(study.get("limits"), "WeakenedThreshold")
    for field in ("min_gain_pct", "max_short_pct", "max_decode_pct"):
        value = limits.get(field)
        _require(type(value) in (float, int) and isfinite(value), "WeakenedThreshold")
        _require(value >= 5 if field == "min_gain_pct" else 0 <= value <= 5, "WeakenedThreshold")
    for field in _BUDGETS:
        _uint(limits.get(field), reason="ResourceLimit")
    return limits


def _disposition(correctness, features, reports, warmups, builds, resources, over_budget,
                 gains, interval, short, decode, limits):
    checks = _record(correctness.get("checks", {}), "MissingCorrectness")
    ablations = _record(correctness.get("ablations", {}), "MissingCorrectness")
    if "FAIL" in checks.values():
        return "FAIL", "CorrectnessFailure"
    if any(ablations.get(f) == "FAIL" for f in features):
        return "FAIL", "AblationCorrectness"
    if (not _REQUIRED_CHECKS <= checks.keys() or any(v != "PASS" for v in checks.values())
            or any(ablations.get(f) != "PASS" for f in features)):
        return "BLOCKED", "MissingCorrectness"
    if len(resources) != 2:
        return "BLOCKED", "MissingResources"
    if any(not reports["without_" + f]["warm_observations"] for f in features):
        return "BLOCKED", "IncompleteAblation"
    if any(warmups[b] < 5 for b in builds):
        return "BLOCKED", "InsufficientWarmups"
    if len(gains) < 30:
        return "BLOCKED", "InsufficientPairs"
    if None in short.values() or None in decode.values():
        return "BLOCKED", "InsufficientObservations"
    if any(not report["warm_observations"] for report in reports.values()):
        return "BLOCKED", "MissingControl"
    if over_budget:
        return "NO PROMOTION", "ResourceLimit"
    if median(gains) < limits["min_gain_pct"]:
        return "NO PROMOTION", "GainBelowFloor"
    if interval[0] <= 0:
        return "NO PROMOTION", "UnestablishedGain"
    if max(short.values()) > limits["max_short_pct"]:
        return "NO PROMOTION", "ShortTurnRegression"
    if max(decode.values()) > limits["max_decode_pct"]:
        return "NO PROMOTION", "DecodeRegression"
    return "CONTINUE INTEGRATION", None


def _claims(claim, report):
    for key, value in _record(claim, "StatisticsMismatch").items():
        if key in ("disposition", "reason"):
            _require(value == report[key], "DispositionMismatch")
        elif key == "unique_allocation_bytes":
            resources = report["winner_resources"]
            _require(resources and _same(value, resources[key]), "SharedPageAccounting")
        elif key in _METRICS:
            expected = report["primary"]["winner"][key]
            _require(expected is not None, "InsufficientObservations")
            _require(type(value) in (int, float) and value == expected, "StatisticsMismatch")
        else:
            _require(key in report and _identical(value, report[key]), "StatisticsMismatch")


def validate_executor_evidence(study):
    """Reconcile a synthetic manifest and its launch log, without executing the runner."""
    _safety(study)
    correctness = _record(study.get("correctness"), "CorrectnessArtifact")
    builds = _builds(study, correctness)
    limits = _limits(study)
    groups, features, unsupported = _coverage(study)
    _replay(study, groups, builds["candidate"]["revision"])
    runs, warmups, failed, timeouts = _launches(study, groups)
    reports, stats, inputs = {}, {}, {}
    for name, group in groups.items():
        reports[name], stats[name] = _series(group, builds)
        if name not in _DIAGNOSTICS:
            settings = group["settings"]
            identity = (settings["seed"], settings["ids_sha256"], settings["teachers_sha256"])
            _require(inputs.setdefault(settings["tokens"], identity) == identity, "InputMismatch")
    instrumentation = _diagnostics(study, groups, reports, runs)
    gains = _pairs(study, runs)
    bootstrap = study.get("bootstrap")
    interval = _interval(gains, bootstrap)
    short = {str(n): _regression(stats[f"m6_{n}"]["warm"][1], stats[f"winner_{n}"]["warm"][1]) for n in _SHORT}
    decode = {}
    for label, field in (("first", "first_decode"), ("all", "decode_128")):
        for i, metric in enumerate(("p50", "p95")):
            decode[f"{label}_{metric}"] = _regression(stats["m6"][field][i], stats["winner"][field][i])

    raw = _record(study.get("resources", {}), "MissingResources")
    resources, over_budget = {}, False
    for name in ("m6", "winner"):
        if name in raw:
            image = builds[groups[name]["config"]["build"]]
            totals = resources[name] = _resources(raw[name], reports[name], image)
            if raw[name]["duplicate_packed_bytes"] or any(totals[k] > limits[b] for b, k in _BUDGETS.items()):
                over_budget = True
    voice = study.get("q4_voice_pair_peak_pss_bytes")
    if voice is not None:
        voice = _uint(voice, positive=True, reason="PssAccounting") <= 3 * (1 << 30)
    disposition, reason = _disposition(correctness, features, reports, warmups, builds, resources, over_budget,
                                       gains, interval, short, decode, limits)
    independent = {}
    for name in _INDEPENDENT:
        if name in reports:
            quant = groups[name]["settings"]["quant"]
            independent.setdefault(quant, {})[name] = reports[name]["p50_ms"]
    removed = {}
    for feature in features:
        duration = reports["without_" + feature]["p50_ms"]
        winner = reports["winner"]["p50_ms"]
        removed[feature] = None if duration is None or winner is None else duration - winner
    arms = ("m6", "winner")
    report = dict(
        kind="synthetic", decision="BLOCKED", promoted=False, board_traffic=None, measured_speedup=None,
        change_defaults=False, home_actions=False, h4=dict(text="open", voice="open"),
        disposition=disposition, reason=reason, failed_runs=failed, timeouts=timeouts,
        warmups_by_build=dict(warmups), warm_observations={a: reports[a]["warm_observations"] for a in arms},
        primary={a: {k: reports[a][k] for k in _METRICS} for a in arms}, primary_pairs=len(gains),
        bootstrap=bootstrap, paired_gain_pct=list(map(float, gains)),
        median_gain_pct=float(median(gains)) if gains else None,
        ci95_pct=list(map(float, interval)) if interval else None,
        short_p95_regression_pct={k: float(v) if v is not None else None for k, v in short.items()},
        decode_regression_pct={k: float(v) if v is not None else None for k, v in decode.items()},
        comparison_ms={a: reports[a]["p50_ms"] for a in _CONTROLS},
        diagnostics_ms={a: reports[a]["p50_ms"] for a in _DIAGNOSTICS}, instrumentation_ms=instrumentation,
        removed_minus_winner_ms=removed, independent_ms=independent,
        sweep=[n for n in _SWEEP if str(n) not in unsupported], tails=[n for n in _TAILS if str(n) not in unsupported],
        unsupported=unsupported, short_routes={str(n): reports[f"winner_{n}"]["executed"] for n in (64, 127)},
        winner_resources=resources.get("winner"), m6_resources=resources.get("m6"), q4_voice_within_limit=voice,
    )
    _claims(study.get("claim"), report)
    return report

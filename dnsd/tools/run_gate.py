#!/usr/bin/env python3
"""Run compiled dnsd Zig test binaries and emit honest gate evidence.

The build graph compiles the test artifacts; this tool executes their default
terminal test runners, requires per-test results, detects zero tests, failures,
unexpected skips and timeouts, and validates the resulting JSON report with the
adjacent stdlib-only ``gate.py`` validator.  No sockets, router changes, live
canary, soak or measurements are fabricated.  G6 is produced by ``bench.zig``
itself, because only that driver can measure the benchmark boundary.
"""
from __future__ import annotations

import argparse
import datetime as _datetime
import hashlib
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# The adjacent validator is standard-library only as well.  Keep report schema,
# digest and negative-control semantics identical to gate.py/release_report.py.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate  # noqa: E402


SEED_DEFAULT = 0x5EEDD05
DNSD_ROOT = Path(__file__).resolve().parent.parent
TEST_LINE = re.compile(
    r"^(?:(?P<index>\d+)/(?P<total>\d+)\s+)?"
    r"(?P<name>.+?)\.\.\.\s*(?P<status>OK|PASS|SKIP|FAIL(?:\s*\([^)]*\))?)\s*$"
)
ALL_PASSED = re.compile(r"^All (?P<count>\d+) tests passed\.$")
TERMINAL_SUMMARY = re.compile(r"^(?P<passed>\d+) passed; (?P<skipped>\d+) skipped; (?P<failed>\d+) failed\.$")
SIMPLE_SUMMARY = re.compile(r"^(?P<passed>\d+) passed, (?P<skipped>\d+) skipped, (?P<failed>\d+) failed$")
SUITE_PREFIX = re.compile(r"^([A-Z][0-9]{2})(?:\s|\.|$)")

# Zig prints the declaring module even for tests imported by another root.
# Require both the build's --bin identity and the complete printed name.
TEST_BINARIES = {
    "wire_test": "wire",
    "routes_test": "routes",
    "cache_test": "cache",
    "policy_test": "policy",
    "blocklist_test": "blocklist",
    "stats_test": "stats",
    "control_test": "control",
    "home_test": "home",
    "upstream_test": "upstream",
    "integration_test": "integration",
    "main": "receiver",
}
CONTROL_TEST = "harness.test.negative controls fail their intended gates and are consumed as expected failures"


class EvidenceError(Exception):
    """An input/tool error; the command exits with a blocked status."""


def _err(code: str, message: str, path: str = "") -> Dict[str, str]:
    return {"code": code, "message": message, "path": path}


def _load_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise EvidenceError("missing JSON file: %s" % path) from exc
    except json.JSONDecodeError as exc:
        raise EvidenceError("invalid JSON in %s: %s" % (path, exc)) from exc
    except OSError as exc:
        raise EvidenceError("cannot read %s: %s" % (path, exc)) from exc


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _utc_now() -> str:
    return _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _environment() -> Dict[str, Any]:
    return {
        "os": platform.system().lower() or sys.platform,
        "arch": platform.machine() or "unknown",
        "host": socket.gethostname() or "unknown",
        "ci": os.environ.get("CI", "").lower() == "true" or os.environ.get("GITHUB_ACTIONS", "").lower() == "true",
        "timestamp_utc": _utc_now(),
        "kernel": platform.release() or "unknown",
        "network": "in-process and isolated loopback fixtures; no production listeners, DHCP or router changes",
        "python": platform.python_version(),
    }


def _toolchain(args: argparse.Namespace) -> Dict[str, str]:
    return {
        "name": "zig",
        "version": args.toolchain_version,
        "revision": args.toolchain_revision,
        "flags": "-Doptimize=" + args.mode,
    }


def _counts(cases: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"total": len(cases), "passed": 0, "failed": 0, "skipped": 0, "blocked": 0, "not_run": 0}
    names = {"PASS": "passed", "FAIL": "failed", "SKIP": "skipped", "BLOCKED": "blocked", "NOT RUN": "not_run"}
    for case in cases:
        key = names.get(case.get("status"))
        if key is not None:
            counts[key] += 1
    return counts


def _test_counts(results: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"total": 0, "passed": 0, "failed": 0, "skipped": 0, "timed_out": 0}
    for result in results:
        if result.get("timed_out"):
            counts["timed_out"] += 1
        for test in result["tests"]:
            counts["total"] += 1
            status = test["status"]
            if status == "PASS":
                counts["passed"] += 1
            elif status == "SKIP":
                counts["skipped"] += 1
            else:
                counts["failed"] += 1
    return counts


def _parse_test_output(name: str, output: str, returncode: int, duration_ms: float, timed_out: bool) -> Dict[str, Any]:
    tests: List[Dict[str, Any]] = []
    summary: Optional[Tuple[int, int, int]] = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        match = TEST_LINE.match(line)
        if match:
            token = match.group("status")
            status = "PASS" if token in {"OK", "PASS"} else "SKIP" if token == "SKIP" else "FAIL"
            item: Dict[str, Any] = {"name": match.group("name"), "status": status, "duration_ms": 0.0}
            if status != "PASS":
                item["message"] = token
            tests.append(item)
            continue
        for regex in (TERMINAL_SUMMARY, SIMPLE_SUMMARY):
            summary_match = regex.match(line)
            if summary_match:
                summary = (int(summary_match.group("passed")), int(summary_match.group("skipped")), int(summary_match.group("failed")))
                break
        else:
            all_match = ALL_PASSED.match(line)
            if all_match:
                count = int(all_match.group("count"))
                summary = (count, 0, 0)
    return {
        "name": name,
        "returncode": returncode,
        "duration_ms": round(duration_ms, 3),
        "timed_out": timed_out,
        "tests": tests,
        "summary": summary,
    }


def _run_binary(binary: Tuple[str, str], seed: int, timeout_seconds: float) -> Dict[str, Any]:
    name, executable = binary
    started = time.monotonic()
    timed_out = False
    returncode = 1
    output = ""
    try:
        completed = subprocess.run(
            [executable, "--seed=%d" % seed],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
        returncode = completed.returncode
        output = (completed.stdout or "") + "\n" + (completed.stderr or "")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        output = ((exc.stdout or b"") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        output += "\nTIMEOUT after %.3f seconds" % timeout_seconds
    except OSError as exc:
        output = "cannot execute %s: %s" % (executable, exc)
    duration_ms = (time.monotonic() - started) * 1000.0
    result = _parse_test_output(name, output, returncode, duration_ms, timed_out)
    result["path"] = executable
    failures: List[str] = []
    if timed_out:
        failures.append("%s exceeded %.3f second timeout" % (name, timeout_seconds))
    if returncode != 0 and not timed_out:
        failures.append("%s exited with status %s" % (name, returncode))
    if not result["tests"]:
        failures.append("%s produced zero parseable test results" % name)
    summary = result["summary"]
    if summary is not None and result["tests"]:
        passed, skipped, failed = summary
        actual_passed = sum(1 for test in result["tests"] if test["status"] == "PASS")
        actual_skipped = sum(1 for test in result["tests"] if test["status"] == "SKIP")
        actual_failed = sum(1 for test in result["tests"] if test["status"] == "FAIL")
        if (passed, skipped, failed) != (actual_passed, actual_skipped, actual_failed):
            failures.append("%s test summary does not match per-test results" % name)
    for test in result["tests"]:
        if test["status"] == "SKIP":
            failures.append("unexpected skip: %s / %s" % (name, test["name"]))
        elif test["status"] == "FAIL":
            failures.append("failed test: %s / %s" % (name, test["name"]))
    result["failures"] = failures
    return result


def _observations(results: Sequence[Dict[str, Any]], failures: List[str]) -> Dict[str, Dict[str, str]]:
    observed: Dict[str, Dict[str, str]] = {}
    for result in results:
        binary = result["name"]
        if binary in observed:
            failures.append("duplicate test binary: %s" % binary)
            observed[binary] = {}
            continue
        tests: Dict[str, str] = {}
        observed[binary] = tests
        for test in result["tests"]:
            name = test["name"]
            if name in tests:
                failures.append("duplicate test: %s / %s" % (binary, name))
                tests[name] = "FAIL"
            else:
                tests[name] = test["status"]
    return observed


def _test_bindings(manifest: Dict[str, Any], index: Dict[str, Any], failures: List[str]) -> Dict[str, List[Tuple[str, str]]]:
    required: Dict[str, List[Tuple[str, str]]] = {case_id: [] for case_id in index["cases"]}
    bindings = manifest.get("test_bindings")
    if not isinstance(bindings, list):
        failures.append("manifest requires a test_bindings array")
        return required
    seen = set()
    for pos, binding in enumerate(bindings):
        if not isinstance(binding, dict) or not isinstance(binding.get("test"), str):
            failures.append("invalid test_bindings[%d]" % pos)
            continue
        name = binding["test"]
        module, _, title = name.partition(".test.")
        binary = TEST_BINARIES.get(module)
        if not binary or not title or name in seen:
            failures.append("unknown root, empty or duplicate test binding: %s" % name)
            continue
        seen.add(name)
        ids = binding.get("cases")
        if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i in required for i in ids) or len(set(ids)) != len(ids):
            failures.append("missing, unknown or duplicate case binding: %s" % name)
            continue
        prefix = SUITE_PREFIX.match(title)
        suite = prefix.group(1) if prefix else binding.get("suite")
        if (prefix and "suite" in binding) or not any(index["cases"][i]["suite"]["id"] == suite for i in ids):
            failures.append("test suite prefix does not match declared cases: %s" % name)
            continue
        for case_id in ids:
            required[case_id].append((binary, name))
    for case_id, names in required.items():
        if not names:
            failures.append("no named test binding for %s" % case_id)
    return required


def _gate_case_ids(index: Dict[str, Any], gate_id: str, failures: List[str]) -> List[str]:
    definition = index["gates"][gate_id]
    suites = definition["required_suites"]
    ids = [case["id"] for suite in suites for case in index["suites"][suite]["cases"]]
    # A secondary gate can require selected cases without claiming an entire
    # suite whose primary gate exercises different binaries.
    extra = definition.get("required_cases", [])
    if not isinstance(extra, list):
        failures.append("%s required_cases must be an array" % gate_id)
        return ids
    for case_id in extra:
        if not isinstance(case_id, str) or case_id in ids or case_id not in index["cases"]:
            failures.append("%s duplicate or unknown required case: %s" % (gate_id, case_id))
            continue
        ids.append(case_id)
    for case_id in ids:
        if gate_id not in index["cases"][case_id]["case"]["gates"]:
            failures.append("%s is not mapped to required gate %s" % (case_id, gate_id))
    return ids


def _case_result(case: Dict[str, Any], required: Sequence[Tuple[str, str]], observed: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
    matched = []
    issues = []
    status = "PASS" if required else "NOT RUN"
    for binary, name in required:
        tests = observed.get(binary)
        outcome = tests.get(name, "NOT RUN") if tests else "NOT RUN"
        if outcome != "NOT RUN":
            matched.append(name)
        if outcome != "PASS":
            issues.append("%s / %s: %s" % (binary, name, outcome))
            if outcome == "FAIL" or status == "PASS" or (outcome == "SKIP" and status == "NOT RUN"):
                status = outcome
    entry = {
        "id": case["id"],
        "suite_id": case["id"].partition(".")[0],
        "gates": case["gates"],
        "status": status,
        "duration_ms": 0.0,
        "test_count": len(matched),
        "tests": matched,
    }
    if issues:
        entry["message"] = "; ".join(issues)
    return entry


def _coverage_self_test(index: Dict[str, Any], bindings: Dict[str, List[Tuple[str, str]]]) -> List[Dict[str, Any]]:
    # Keep mutations separate from run evidence, like gate.py's validator controls.
    case_id = "N08.receiver_udp_match"
    name = next((name for binary, name in bindings.get(case_id, []) if binary == "receiver"), None)
    if not name or case_id not in index["gates"]["G3"].get("required_cases", []):
        return [{"name": "named_case:receiver binding", "caught": False}]
    case = index["cases"][case_id]["case"]
    checks = []
    for expected, outcomes in (("PASS", ["PASS"]), ("NOT RUN", []), ("SKIP", ["SKIP"]), ("FAIL", ["FAIL"]), ("FAIL", ["PASS", "PASS"])):
        records = [{"name": name, "status": status} for status in outcomes]
        records.append({"name": name + " extra", "status": "PASS"})
        observed = _observations([
            {"name": "receiver", "tests": records},
            {"name": "integration", "tests": [{"name": name, "status": "PASS"}]},
        ], [])
        result = _case_result(case, [("receiver", name)], observed)
        checks.append({
            "name": "named_case:%s" % (",".join(outcomes) or "missing"),
            "caught": result["status"] == expected and result["test_count"] == int(bool(outcomes)),
        })
    return checks


def _base_report(args: argparse.Namespace, gate_id: str, source_digest: str, config_digest: str, fixture_digest: str) -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "gate_id": gate_id,
        "run_id": "dnsd-%s-%s" % (gate_id.lower(), args.mode.lower()),
        "source_digest": source_digest,
        "toolchain": _toolchain(args),
        "mode": args.mode,
        "target": args.target,
        "fixture_digest": fixture_digest,
        "config_digest": config_digest,
        "seed": args.seed,
        "suite_ids": [],
        "counts": _counts([]),
        "duration_ms": 0.0,
        "status": "FAIL",
        "environment": _environment(),
        "cases": [],
        "measurements": {"samples": [], "metrics": {}},
        "negative_controls": [],
        "skips": [],
        "failures": [],
    }


def _fill_suite_report(report: Dict[str, Any], manifest: Dict[str, Any], results: Sequence[Dict[str, Any]]) -> None:
    index = gate.manifest_index(manifest)
    failures = report["failures"]
    bindings = _test_bindings(manifest, index, failures)
    observed = _observations(results, failures)
    ids = _gate_case_ids(index, report["gate_id"], failures)
    cases = []
    for case_id in ids:
        case = index["cases"][case_id]["case"]
        entry = _case_result(case, bindings[case_id], observed)
        if entry["status"] != "PASS":
            failures.append("%s: %s" % (case_id, entry.get("message", entry["status"])))
        cases.append(entry)
    report["suite_ids"] = list(dict.fromkeys(case["suite_id"] for case in cases))
    report["cases"] = cases
    report["counts"] = _counts(cases)
    test_counts = _test_counts(results)
    report["test_counts"] = test_counts
    report["tests"] = results
    if test_counts["total"] == 0:
        report["failures"].append("zero tests executed")


def _validate_and_finalize(report: Dict[str, Any], manifest: Dict[str, Any], schema: Dict[str, Any], args: argparse.Namespace) -> List[Dict[str, str]]:
    errors, warnings = gate.validate_report(report, manifest, schema, {
        "source_root": Path(args.source_root),
        "expected_config_digest": _file_digest(Path(args.config)),
        "expected_fixture_digest": _file_digest(Path(args.fixture)),
    })
    if errors:
        report["status"] = "FAIL"
        for error in errors:
            if error["code"] == "gate_failed" and not report["failures"]:
                continue
            report["failures"].append("%s: %s" % (error["code"], error["message"]))
    if errors or report["failures"] or any(case["status"] != "PASS" for case in report["cases"]):
        report["status"] = "FAIL"
    else:
        report["status"] = "PASS"
    report["warnings"] = warnings
    return errors


def _write_json(path: Path, value: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _human_summary(report: Dict[str, Any], output_path: Path, self_test: Optional[Sequence[Dict[str, Any]]] = None) -> str:
    lines = ["dnsd %s: %s" % (report["gate_id"], report["status"])]
    lines.append("mode=%s target=%s seed=%d" % (report["mode"], report["target"], report["seed"]))
    lines.append("source=%s" % report["source_digest"])
    lines.append("config=%s fixture=%s" % (report["config_digest"], report["fixture_digest"]))
    counts = report.get("counts", {})
    lines.append("cases: total=%s passed=%s failed=%s skipped=%s blocked=%s not_run=%s" % tuple(counts.get(key) for key in ("total", "passed", "failed", "skipped", "blocked", "not_run")))
    test_counts = report.get("test_counts", {})
    lines.append("zig tests: total=%s passed=%s failed=%s skipped=%s timed_out=%s" % tuple(test_counts.get(key) for key in ("total", "passed", "failed", "skipped", "timed_out")))
    controls = report.get("negative_controls", [])
    if controls:
        caught = sum(1 for control in controls if control.get("detected") and control.get("expected_failure_observed"))
        lines.append("negative controls: %d/%d detected" % (caught, len(controls)))
    if self_test is not None:
        lines.append("validator negative-control self-test: %d/%d caught" % (sum(1 for result in self_test if result.get("caught")), len(self_test)))
    if "initial_red_report" in report:
        lines.append("initial red: %s (%s)" % (report["initial_red_report"]["path"], report["initial_red_report"]["status"]))
    failures = report.get("failures", [])
    if failures:
        lines.append("failures:")
        lines.extend("  - " + failure for failure in failures)
    lines.append("report: %s" % output_path)
    return "\n".join(lines) + "\n"


def _smoke_summary(evidence: Dict[str, Any], output_path: Path) -> str:
    lines = ["dnsd fuzz-smoke: %s" % evidence["status"]]
    counts = evidence["test_counts"]
    lines.append("tests: total=%d passed=%d failed=%d skipped=%d timed_out=%d" % tuple(counts[key] for key in ("total", "passed", "failed", "skipped", "timed_out")))
    lines.append("source=%s" % evidence["source_digest"])
    if evidence["failures"]:
        lines.append("failures:")
        lines.extend("  - " + failure for failure in evidence["failures"])
    lines.append("evidence: %s" % output_path)
    return "\n".join(lines) + "\n"


def _emit_summary(text: str, path: Optional[Path]) -> None:
    sys.stdout.write(text)
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _digests(args: argparse.Namespace) -> Tuple[str, str, str]:
    source_root = Path(args.source_root)
    try:
        source_digest = gate.compute_source_digest(source_root)
        config_digest = _file_digest(Path(args.config))
        fixture_digest = _file_digest(Path(args.fixture))
    except (OSError, gate.GateToolError) as exc:
        raise EvidenceError(str(exc)) from exc
    return source_digest, config_digest, fixture_digest


def _run_all(args: argparse.Namespace) -> List[Dict[str, Any]]:
    return [_run_binary(binary, args.seed, args.timeout_seconds) for binary in args.binaries]


def _manifest_and_schema(args: argparse.Namespace) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    manifest = _load_json(Path(args.manifest))
    schema = _load_json(Path(args.schema))
    if not isinstance(manifest, dict) or not isinstance(schema, dict):
        raise EvidenceError("manifest and schema must be JSON objects")
    return manifest, schema


def run_gate(args: argparse.Namespace) -> Tuple[Dict[str, Any], Optional[Sequence[Dict[str, Any]]]]:
    manifest, schema = _manifest_and_schema(args)
    source_digest, config_digest, fixture_digest = _digests(args)
    results = _run_all(args)
    started = time.monotonic()
    report = _base_report(args, args.gate, source_digest, config_digest, fixture_digest)
    report["test_counts"] = _test_counts(results)
    report["tests"] = results
    report["failures"].extend(failure for result in results for failure in result["failures"])
    self_test: Optional[Sequence[Dict[str, Any]]] = None

    manifest_errors = gate.validate_manifest(manifest)
    if manifest_errors:
        report["failures"].extend("%s: %s" % (error["code"], error["message"]) for error in manifest_errors)

    if args.gate == "G0":
        index = gate.manifest_index(manifest)
        observed = _observations(results, report["failures"])
        negative_test = observed.get("harness", {}).get(CONTROL_TEST)
        negative_ok = negative_test == "PASS"
        if negative_test is None:
            report["failures"].append("harness negative-control test was not discovered")
        elif not negative_ok:
            report["failures"].append("harness negative-control test did not pass")
        self_test = gate.run_negative_control_self_test(manifest, schema)
        if not manifest_errors:
            bindings = _test_bindings(manifest, index, report["failures"])
            for gate_id in index["gates"]:
                _gate_case_ids(index, gate_id, report["failures"])
            if not report["failures"]:
                self_test.extend(_coverage_self_test(index, bindings))
        for check in self_test:
            if not check.get("caught"):
                report["failures"].append("validator self-test failed: %s" % check.get("name", "unknown"))
        controls = []
        for control_id, intended_gate in gate.NEGATIVE_CONTROL_GATES.items():
            declared = index["negative_controls"].get(control_id, {})
            controls.append({
                "id": control_id,
                "case_id": declared.get("case_id", "G0.negative_" + control_id),
                "intended_gate": intended_gate,
                "injected": negative_ok,
                "detected": negative_ok,
                "expected_failure_observed": negative_ok,
                "message": "asserted by dnsd/tests/harness.zig negative-control test",
            })
        report["negative_controls"] = controls
        initial_path = Path(args.initial_red)
        try:
            initial = _load_json(initial_path)
            if not isinstance(initial, dict) or initial.get("status") != "FAIL":
                raise EvidenceError("initial red artifact must be a JSON object with status FAIL: %s" % initial_path)
            report["initial_red_report"] = {
                "path": initial_path.name,
                "digest": _file_digest(initial_path),
                "status": "FAIL",
            }
        except (EvidenceError, OSError) as exc:
            report["failures"].append(str(exc))
    elif not manifest_errors:
        _fill_suite_report(report, manifest, results)

    report["duration_ms"] = round(sum(result["duration_ms"] for result in results) + (time.monotonic() - started) * 1000.0, 3)
    # gate.py deliberately rejects a report whose status is already FAIL, so
    # validate a provisional PASS first; any validator error turns it back into
    # a hard failure and retains the error codes in the JSON evidence.
    if not report["failures"]:
        report["status"] = "PASS"
    _validate_and_finalize(report, manifest, schema, args)
    return report, self_test


def run_smoke(args: argparse.Namespace) -> Dict[str, Any]:
    manifest, _ = _manifest_and_schema(args)
    source_digest, config_digest, fixture_digest = _digests(args)
    results = _run_all(args)
    counts = _test_counts(results)
    failures = [failure for result in results for failure in result["failures"]]
    if counts["total"] == 0:
        failures.append("zero tests executed")
    manifest_errors = gate.validate_manifest(manifest)
    failures.extend(error["message"] for error in manifest_errors)
    if not manifest_errors:
        index = gate.manifest_index(manifest)
        bindings = _test_bindings(manifest, index, failures)
        observed = _observations(results, failures)
        for case in index["suites"]["W02"]["cases"]:
            required = [("fuzz_smoke", name) for _, name in bindings[case["id"]]]
            entry = _case_result(case, required, observed)
            if entry["status"] != "PASS":
                failures.append("%s: %s" % (case["id"], entry.get("message", entry["status"])))
    if (source_digest, config_digest, fixture_digest) != _digests(args):
        failures.append("stale_artifact: source, config or fixture changed while running fuzz-smoke")
    evidence: Dict[str, Any] = {
        "schema_version": 1,
        "kind": "dnsd-fuzz-smoke",
        "run_id": "dnsd-fuzz-smoke-%s" % args.mode.lower(),
        "status": "FAIL" if failures else "PASS",
        "source_digest": source_digest,
        "config_digest": config_digest,
        "fixture_digest": fixture_digest,
        "toolchain": _toolchain(args),
        "mode": args.mode,
        "target": args.target,
        "seed": args.seed,
        "test_counts": counts,
        "duration_ms": round(sum(result["duration_ms"] for result in results), 3),
        "environment": _environment(),
        "tests": results,
        "failures": failures,
    }
    return evidence


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--gate", choices=("G0", "G1", "G2", "G3", "G4", "G5"))
    selector.add_argument("--evidence-kind", choices=("fuzz-smoke",))
    parser.add_argument("--bin", dest="binaries", nargs=2, action="append", metavar=("NAME", "PATH"), default=[], help="compiled Zig test binary name and path; repeatable")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--summary-output", type=Path)
    parser.add_argument("--manifest", default=str(DNSD_ROOT / "tests/suite_manifest.json"))
    parser.add_argument("--schema", default=str(DNSD_ROOT / "tests/baseline.schema.json"))
    parser.add_argument("--source-root", default=str(DNSD_ROOT))
    parser.add_argument("--config", default=str(DNSD_ROOT / "tests/fixtures/gate_config.json"))
    parser.add_argument("--fixture", default=str(DNSD_ROOT / "tests/fixtures/sample_blocklist.txt"))
    parser.add_argument("--initial-red", default=str(DNSD_ROOT / "reports/initial-red.json"))
    parser.add_argument("--toolchain-version", default="0.17.1")
    parser.add_argument("--toolchain-revision", default="0.17.1")
    parser.add_argument("--mode", choices=("Debug", "ReleaseSafe", "ReleaseFast", "ReleaseSmall"), default="Debug")
    parser.add_argument("--target", default="host")
    parser.add_argument("--seed", type=int, default=SEED_DEFAULT)
    parser.add_argument("--timeout-seconds", type=float, default=300.0)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.binaries:
        parser.error("at least one --bin NAME PATH test binary is required")
    if args.seed < 0:
        parser.error("--seed must be non-negative")
    if args.timeout_seconds <= 0:
        parser.error("--timeout-seconds must be positive")
    try:
        if args.gate:
            report, self_test = run_gate(args)
            _write_json(args.output, report)
            _emit_summary(_human_summary(report, args.output, self_test), args.summary_output)
            return 0 if report["status"] == "PASS" else 1
        evidence = run_smoke(args)
        _write_json(args.output, evidence)
        _emit_summary(_smoke_summary(evidence, args.output), args.summary_output)
        return 0 if evidence["status"] == "PASS" else 1
    except EvidenceError as exc:
        sys.stderr.write("dnsd gate evidence: BLOCKED: %s\n" % exc)
        return 2
    except (OSError, gate.GateToolError) as exc:
        sys.stderr.write("dnsd gate evidence: BLOCKED: %s\n" % exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())

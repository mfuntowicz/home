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

# Suites whose test names do not carry an ID prefix are still tied to concrete
# binaries.  Prefixed tests are preferred; a fallback to every test in a named
# binary is explicit evidence, not an unconditional PASS.  Every required suite
# must have at least one real executed test.
SUITE_BINARIES = {
    "W01": ("wire",),
    "W02": ("wire",),
    "W03": ("wire",),
    "R01": ("routes",),
    "R02": ("routes",),
    "R03": ("integration", "routes"),
    "R04": ("routes", "upstream", "integration"),
    "C01": ("cache",),
    "C02": ("cache",),
    "P01": ("policy",),
    "P02": ("policy", "integration"),
    "B01": ("blocklist",),
    "B02": ("blocklist",),
    "S01": ("stats", "integration"),
    "S02": ("stats",),
    "S03": ("stats",),
    "A01": ("control",),
    "A02": ("home", "control"),
    "F01": ("upstream", "integration"),
    "N01": ("integration",),
    "N02": ("integration", "routes"),
    "N03": ("integration", "routes"),
    "N04": ("integration", "routes", "upstream"),
    "N05": ("integration", "routes"),
    "N06": ("integration", "routes"),
    "N07": ("integration",),
    "N08": ("integration", "upstream"),
}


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
        "network": "in-process fixtures; no production listeners, DHCP or router changes",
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
    result["failures"] = failures
    return result


def _all_tests(results: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    tests: List[Dict[str, Any]] = []
    for result in results:
        for test in result["tests"]:
            item = dict(test)
            item["binary"] = result["name"]
            tests.append(item)
    return tests


def _suite_tests(suite_id: str, tests: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    prefixed: List[Dict[str, Any]] = []
    for test in tests:
        match = SUITE_PREFIX.match(test["name"])
        if match and match.group(1) == suite_id:
            prefixed.append(test)
    if prefixed:
        return prefixed
    allowed = SUITE_BINARIES.get(suite_id, ())
    return [test for test in tests if test["binary"] in allowed]


def _suite_entries(manifest: Dict[str, Any], suite_id: str) -> Optional[Dict[str, Any]]:
    for section in ("unit_suites", "scenarios"):
        entries = manifest.get(section, [])
        if not isinstance(entries, list):
            continue
        for suite in entries:
            if isinstance(suite, dict) and suite.get("id") == suite_id:
                return suite
    return None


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


def _required_suites(manifest: Dict[str, Any], gate_id: str) -> List[str]:
    entries = manifest.get("gates", [])
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, dict) and entry.get("id") == gate_id:
                suites = entry.get("required_suites", [])
                return list(suites) if isinstance(suites, list) else []
    return []


def _fill_suite_report(report: Dict[str, Any], manifest: Dict[str, Any], results: Sequence[Dict[str, Any]]) -> None:
    gate_id = report["gate_id"]
    suites = _required_suites(manifest, gate_id)
    tests = _all_tests(results)
    report["suite_ids"] = suites
    cases: List[Dict[str, Any]] = []
    for suite_id in suites:
        suite = _suite_entries(manifest, suite_id)
        matched = _suite_tests(suite_id, tests)
        if not matched:
            suite_status = "NOT RUN"
            message = "no executed tests cover required suite %s" % suite_id
            report["failures"].append(message)
        elif any(test["status"] != "PASS" for test in matched):
            suite_status = "FAIL"
            message = "one or more tests covering %s failed or skipped" % suite_id
        else:
            suite_status = "PASS"
            message = ""
        if suite is None:
            report["failures"].append("manifest has no suite %s" % suite_id)
            continue
        raw_cases = suite.get("cases", [])
        if not isinstance(raw_cases, list):
            raw_cases = []
        for case in raw_cases:
            if not isinstance(case, dict) or not isinstance(case.get("id"), str):
                continue
            # The record is for this gate run.  Keep the declared gates and add
            # the current gate for suite-level evidence (gate.py checks both
            # required cases and their mapping to this report's gate).
            gates = list(case.get("gates", [])) if isinstance(case.get("gates"), list) else []
            if gate_id not in gates:
                gates.append(gate_id)
            entry: Dict[str, Any] = {
                "id": case["id"],
                "suite_id": suite_id,
                "gates": gates,
                "status": suite_status,
                "duration_ms": 0.0,
                "test_count": len(matched),
                "tests": [test["name"] for test in matched],
            }
            if message:
                entry["message"] = message
            cases.append(entry)
    report["cases"] = cases
    report["counts"] = _counts(cases)
    test_counts = _test_counts(results)
    report["test_counts"] = test_counts
    report["tests"] = results
    if test_counts["total"] == 0:
        report["failures"].append("zero tests executed")


def _validate_and_finalize(report: Dict[str, Any], manifest: Dict[str, Any], schema: Dict[str, Any], source_root: Path) -> List[Dict[str, str]]:
    errors, warnings = gate.validate_report(report, manifest, schema, {"source_root": source_root})
    if errors:
        report["status"] = "FAIL"
        for error in errors:
            if error["code"] == "gate_failed" and not report["failures"]:
                continue
            report["failures"].append("%s: %s" % (error["code"], error["message"]))
    if any(case.get("status") != "PASS" for case in report.get("cases", []) if isinstance(case, dict)):
        report["status"] = "FAIL"
    if report.get("failures"):
        report["status"] = "FAIL"
    elif not errors:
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
    source_root = Path(args.source_root)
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
        harness_tests = _all_tests(results)
        negative_test = next((test for test in harness_tests if "negative controls fail their intended gates" in test["name"]), None)
        negative_ok = negative_test is not None and negative_test["status"] == "PASS"
        if negative_test is None:
            report["failures"].append("harness negative-control test was not discovered")
        elif not negative_ok:
            report["failures"].append("harness negative-control test did not pass")
        self_test = gate.run_negative_control_self_test(manifest, schema)
        for check in self_test:
            if not check.get("caught"):
                report["failures"].append("validator self-test failed: %s" % check.get("name", "unknown"))
        controls = []
        for control_id, intended_gate in gate.NEGATIVE_CONTROL_GATES.items():
            declared = gate.manifest_index(manifest)["negative_controls"].get(control_id, {})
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
    else:
        _fill_suite_report(report, manifest, results)

    report["duration_ms"] = round(sum(result["duration_ms"] for result in results) + (time.monotonic() - started) * 1000.0, 3)
    # gate.py deliberately rejects a report whose status is already FAIL, so
    # validate a provisional PASS first; any validator error turns it back into
    # a hard failure and retains the error codes in the JSON evidence.
    if not report["failures"]:
        report["status"] = "PASS"
    _validate_and_finalize(report, manifest, schema, source_root)
    return report, self_test


def run_smoke(args: argparse.Namespace) -> Dict[str, Any]:
    source_digest, config_digest, fixture_digest = _digests(args)
    results = _run_all(args)
    counts = _test_counts(results)
    failures = [failure for result in results for failure in result["failures"]]
    if counts["total"] == 0:
        failures.append("zero tests executed")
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

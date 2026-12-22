#!/usr/bin/env python3
"""Validate dnsd G0-G7 reports and release evidence.

The validator deliberately uses only the Python standard library and the
repository's stdlib-only gate.py baseline validator. It never contacts a
network, changes a router, starts a listener, or manufactures evidence.

Exit status:
  0  all required gates PASS and complete release evidence is present
  1  a report or release-evidence check FAILs
  2  required input is missing/unreadable, a gate is BLOCKED/NOT RUN, or the
     release is incomplete
"""
from __future__ import annotations

import argparse
import datetime as _datetime
import hashlib
import json
import math
from pathlib import Path
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# gate.py is adjacent to this file and is itself standard-library only. Reuse
# its schema, manifest, count, negative-control and stale-artifact checks so a
# release cannot disagree with the gate validator.
import gate

GATES = tuple("G%d" % index for index in range(8))
DIGEST_PREFIX = "sha256:"
DEFAULT_MIN_SOAK_HOURS = 72.0
REQUIRED_CANARY_CHECKS = (
    "a",
    "aaaa",
    "ptr",
    "allowed_cross_vlan",
    "forbidden_cross_vlan",
    "warm",
    "local_negative",
    "resume_after_two_minutes",
    "reporting_attribution",
)
REQUIRED_RUNBOOK_MARKERS = (
    "router owns dhcp",
    "option 6",
    "rdnss",
    "rollback",
    "canary",
)


class ReleaseInputError(Exception):
    """An input/output or command-line problem, not a validation result."""


def _err(code: str, message: str, path: str = "") -> Dict[str, str]:
    return {"code": code, "message": message, "path": path}


def _warn(code: str, message: str, path: str = "") -> Dict[str, str]:
    return {"code": code, "message": message, "path": path}


def _load_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise ReleaseInputError("missing JSON file: %s" % path) from exc
    except json.JSONDecodeError as exc:
        raise ReleaseInputError("invalid JSON in %s: %s" % (path, exc)) from exc
    except OSError as exc:
        raise ReleaseInputError("cannot read %s: %s" % (path, exc)) from exc


def _write_json(path: Path, value: Any) -> None:
    try:
        path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as exc:
        raise ReleaseInputError("cannot write %s: %s" % (path, exc)) from exc


def _is_digest(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith(DIGEST_PREFIX):
        return False
    hex_part = value[len(DIGEST_PREFIX):]
    return len(hex_part) == 64 and all(char in "0123456789abcdef" for char in hex_part)


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return DIGEST_PREFIX + digest.hexdigest()


def _parse_time(value: Any) -> Optional[_datetime.datetime]:
    if not isinstance(value, str):
        return None
    try:
        parsed = _datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(_datetime.timezone.utc)


def _number(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(float(value))
    except (OverflowError, ValueError):
        return False


def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _safe_relative(path_text: Any) -> bool:
    if not _nonempty(path_text):
        return False
    path = Path(path_text)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in path_text and "\x00" not in path_text


def _collect_inputs(inputs: Sequence[Path]) -> List[Path]:
    paths: List[Path] = []
    seen = set()
    for input_path in inputs:
        if not input_path.exists():
            raise ReleaseInputError("report input does not exist: %s" % input_path)
        candidates: Iterable[Path]
        if input_path.is_dir():
            candidates = sorted(input_path.rglob("*.json"))
        else:
            candidates = (input_path,)
        for candidate in candidates:
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            paths.append(candidate)
    if not paths:
        raise ReleaseInputError("no JSON report inputs were found")
    return paths


def _default_paths() -> Tuple[Path, Path, Path, Path]:
    root = Path(__file__).resolve().parents[1]
    return root / "tests/suite_manifest.json", root / "tests/baseline.schema.json", root / "docs/runbook.md", root


def _gate_options(args: argparse.Namespace) -> Dict[str, Any]:
    return {
        "source_root": args.source_root,
        "expected_source_digest": args.expected_source_digest,
        "expected_fixture_digest": args.expected_fixture_digest,
        "expected_config_digest": args.expected_config_digest,
        "artifact_root": args.artifact_root,
        "max_age_seconds": args.max_age_seconds,
        "now": args.now,
        "allow_partial": args.allow_partial,
    }


def _validate_measurement_values(gate_id: str, report: Dict[str, Any]) -> List[Dict[str, str]]:
    errors: List[Dict[str, str]] = []
    measurements = report.get("measurements")
    if not isinstance(measurements, dict):
        return errors
    metrics = measurements.get("metrics", {})
    if not isinstance(metrics, dict):
        return errors
    required = ("p50_ms", "p95_ms", "p99_ms", "throughput_qps") if gate_id == "G6" else ("soak_hours", "loss_count", "p99_ms") if gate_id == "G7" else ()
    for field in required:
        value = metrics.get(field)
        if value is not None and (not _number(value) or value < 0):
            errors.append(_err("measurement_not_finite", "%s must be finite and non-negative" % field, "measurements.metrics." + field))
    if gate_id == "G6":
        samples = measurements.get("samples", [])
        if isinstance(samples, list):
            for index, value in enumerate(samples):
                if not _number(value) or value < 0:
                    errors.append(_err("sample_not_finite", "raw measurement samples must be finite and non-negative", "measurements.samples[%d]" % index))
                    break
        percentiles = [metrics.get(field) for field in ("p50_ms", "p95_ms", "p99_ms")]
        if all(_number(value) for value in percentiles) and not (percentiles[0] <= percentiles[1] <= percentiles[2]):
            errors.append(_err("percentile_order", "p50_ms, p95_ms and p99_ms must be ordered", "measurements.metrics"))
    return errors


def _validate_release_evidence(
    report: Dict[str, Any],
    args: argparse.Namespace,
    runbook_path: Path,
    report_path: Path,
) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    """Validate evidence that is intentionally outside the baseline schema."""
    errors: List[Dict[str, str]] = []
    evidence = report.get("release_evidence")
    summary: Dict[str, Any] = {
        "soak": {"status": "MISSING"},
        "live_vlan_canary": {"status": "MISSING", "vlans": []},
        "rollback": {"status": "MISSING"},
        "runbook": {"status": "MISSING", "path": str(runbook_path)},
    }
    if not isinstance(evidence, dict):
        errors.append(_err("release_evidence_missing", "G7 requires release_evidence with soak, live VLAN canary, rollback and runbook records", "release_evidence"))
        return errors, summary

    # Soak: structured evidence must identify a real target run, duration and
    # zero unexplained loss. A host-only benchmark cannot satisfy this gate.
    soak = evidence.get("soak")
    if not isinstance(soak, dict):
        errors.append(_err("soak_evidence_missing", "G7 requires a soak evidence object", "release_evidence.soak"))
    else:
        summary["soak"] = {"status": soak.get("status", "MISSING"), "duration_hours": soak.get("duration_hours")}
        if soak.get("status") != "PASS":
            errors.append(_err("soak_not_passed", "soak evidence status must be PASS", "release_evidence.soak.status"))
        if not _number(soak.get("duration_hours")) or soak.get("duration_hours") < args.min_soak_hours:
            errors.append(_err("soak_duration_missing_or_short", "soak duration_hours must be at least %.3f" % args.min_soak_hours, "release_evidence.soak.duration_hours"))
        if not _number(soak.get("loss_count")) or soak.get("loss_count") != 0:
            errors.append(_err("soak_loss", "soak loss_count must be numeric and exactly zero", "release_evidence.soak.loss_count"))
        if soak.get("hardware_verified") is not True:
            errors.append(_err("soak_hardware_unverified", "soak must be recorded on verified target hardware", "release_evidence.soak.hardware_verified"))
        if not _nonempty(soak.get("target")):
            errors.append(_err("soak_target_missing", "soak target must be recorded", "release_evidence.soak.target"))
        if not _nonempty(soak.get("artifact")) or not _safe_relative(soak.get("artifact")):
            errors.append(_err("soak_artifact_missing", "soak artifact must be a safe relative path", "release_evidence.soak.artifact"))
        if not _is_digest(soak.get("digest")):
            errors.append(_err("soak_digest_missing", "soak artifact digest must be sha256:<64 lowercase hex>", "release_evidence.soak.digest"))
        if not _parse_time(soak.get("completed_at")):
            errors.append(_err("soak_timestamp_missing", "soak completed_at must be a UTC timestamp", "release_evidence.soak.completed_at"))
        if _safe_relative(soak.get("artifact")):
            artifact_path = (args.artifact_root or report_path.parent) / soak["artifact"]
            try:
                actual = _file_digest(artifact_path)
            except OSError as exc:
                errors.append(_err("soak_artifact_unreadable", str(exc), "release_evidence.soak.artifact"))
            else:
                if actual != soak.get("digest"):
                    errors.append(_err("soak_artifact_stale", "soak artifact digest does not match the evidence", "release_evidence.soak.digest"))

    # Live canary: one authorized client per VLAN and every required check must
    # be present and PASS. A missing A/AAAA/PTR check is not a silent skip.
    canary = evidence.get("live_vlan_canary")
    if not isinstance(canary, dict):
        errors.append(_err("canary_evidence_missing", "G7 requires live VLAN canary evidence", "release_evidence.live_vlan_canary"))
    else:
        canary_summary: Dict[str, Any] = {"status": canary.get("status", "MISSING"), "vlans": []}
        summary["live_vlan_canary"] = canary_summary
        if canary.get("status") != "PASS":
            errors.append(_err("canary_not_passed", "live VLAN canary status must be PASS", "release_evidence.live_vlan_canary.status"))
        if canary.get("hardware_verified") is not True:
            errors.append(_err("canary_hardware_unverified", "live VLAN canary must be recorded on verified target hardware", "release_evidence.live_vlan_canary.hardware_verified"))
        if not _nonempty(canary.get("operator")):
            errors.append(_err("canary_operator_missing", "live VLAN canary must name the authorizing operator", "release_evidence.live_vlan_canary.operator"))
        if not _parse_time(canary.get("completed_at")):
            errors.append(_err("canary_timestamp_missing", "live VLAN canary completed_at must be a UTC timestamp", "release_evidence.live_vlan_canary.completed_at"))
        if not _nonempty(canary.get("artifact")) or not _safe_relative(canary.get("artifact")):
            errors.append(_err("canary_artifact_missing", "live VLAN canary artifact must be a safe relative path", "release_evidence.live_vlan_canary.artifact"))
        if not _is_digest(canary.get("digest")):
            errors.append(_err("canary_digest_missing", "live VLAN canary artifact digest must be sha256:<64 lowercase hex>", "release_evidence.live_vlan_canary.digest"))
        vlans = canary.get("vlans")
        if not isinstance(vlans, list) or not vlans:
            errors.append(_err("canary_zero_vlans", "live VLAN canary must contain at least one VLAN", "release_evidence.live_vlan_canary.vlans"))
        else:
            seen_vlans = set()
            for index, vlan in enumerate(vlans):
                path = "release_evidence.live_vlan_canary.vlans[%d]" % index
                if not isinstance(vlan, dict):
                    errors.append(_err("canary_vlan_invalid", "VLAN canary entry must be an object", path))
                    continue
                view = vlan.get("view")
                vlan_id = vlan.get("vlan_id")
                if not _nonempty(view):
                    errors.append(_err("canary_view_missing", "canary VLAN view is required", path + ".view"))
                if not isinstance(vlan_id, int) or isinstance(vlan_id, bool) or vlan_id <= 0:
                    errors.append(_err("canary_vlan_id_missing", "canary vlan_id must be a positive integer", path + ".vlan_id"))
                key = (view, vlan_id)
                if key in seen_vlans:
                    errors.append(_err("canary_duplicate_vlan", "duplicate VLAN canary entry", path))
                seen_vlans.add(key)
                if not _nonempty(vlan.get("client")):
                    errors.append(_err("canary_client_missing", "canary must identify one authorized client (redacted identifier is acceptable)", path + ".client"))
                checks = vlan.get("checks")
                if not isinstance(checks, dict):
                    errors.append(_err("canary_checks_missing", "canary checks object is required", path + ".checks"))
                    checks = {}
                for check_name in REQUIRED_CANARY_CHECKS:
                    check_value = checks.get(check_name)
                    if check_name == "aaaa" and check_value == "NOT CONFIGURED":
                        if vlan.get("ipv6_configured") is not False or not _nonempty(vlan.get("aaaa_reason")):
                            errors.append(_err("canary_unconfigured_ipv6_unjustified", "AAAA=NOT CONFIGURED requires ipv6_configured=false and a non-empty aaaa_reason", path + ".checks.aaaa"))
                    elif check_value != "PASS":
                        errors.append(_err("canary_check_not_passed", "required canary check %s is missing or not PASS" % check_name, path + ".checks." + check_name))
                if vlan.get("ipv6_configured") is False and checks.get("aaaa") == "PASS":
                    errors.append(_err("canary_ipv6_status_mismatch", "AAAA cannot be PASS when ipv6_configured=false", path + ".ipv6_configured"))
                canary_summary["vlans"].append({"view": view, "vlan_id": vlan_id, "checks": {name: checks.get(name, "MISSING") for name in REQUIRED_CANARY_CHECKS}})
        if _safe_relative(canary.get("artifact")):
            artifact_path = (args.artifact_root or report_path.parent) / canary["artifact"]
            try:
                actual = _file_digest(artifact_path)
            except OSError as exc:
                errors.append(_err("canary_artifact_unreadable", str(exc), "release_evidence.live_vlan_canary.artifact"))
            else:
                if actual != canary.get("digest"):
                    errors.append(_err("canary_artifact_stale", "live VLAN canary artifact digest does not match the evidence", "release_evidence.live_vlan_canary.digest"))

    # Rollback drill: restoring original resolver settings and validating both
    # local and public resolution are mandatory, not a documentation-only claim.
    rollback = evidence.get("rollback")
    if not isinstance(rollback, dict):
        errors.append(_err("rollback_evidence_missing", "G7 requires a rollback drill evidence object", "release_evidence.rollback"))
    else:
        summary["rollback"] = {"status": rollback.get("status", "MISSING"), "drill_at": rollback.get("drill_at")}
        if rollback.get("status") != "PASS":
            errors.append(_err("rollback_not_passed", "rollback drill status must be PASS", "release_evidence.rollback.status"))
        required_true = (
            "original_resolvers_saved",
            "original_lifetimes_saved",
            "restored",
            "clients_renewed",
            "local_resolution_verified",
            "public_resolution_verified",
            "old_service_reachable",
            "operator_approved",
        )
        for field in required_true:
            if rollback.get(field) is not True:
                errors.append(_err("rollback_step_missing", "rollback drill field %s must be true" % field, "release_evidence.rollback." + field))
        if rollback.get("automatic_router_changes") is not False:
            errors.append(_err("rollback_automatic_router_change", "rollback evidence must explicitly state automatic_router_changes=false", "release_evidence.rollback.automatic_router_changes"))
        if not _nonempty(rollback.get("operator")):
            errors.append(_err("rollback_operator_missing", "rollback drill must name the authorizing operator", "release_evidence.rollback.operator"))
        if not _parse_time(rollback.get("drill_at")):
            errors.append(_err("rollback_timestamp_missing", "rollback drill_at must be a UTC timestamp", "release_evidence.rollback.drill_at"))

    # Runbook: compare the evidence digest to the actual checked-out runbook and
    # require operational sections, not just a path string.
    runbook = evidence.get("runbook")
    if not isinstance(runbook, dict):
        errors.append(_err("runbook_evidence_missing", "G7 requires runbook evidence", "release_evidence.runbook"))
    else:
        summary["runbook"] = {"status": runbook.get("status", "MISSING"), "path": runbook.get("path"), "digest": runbook.get("digest")}
        if runbook.get("status") != "PASS":
            errors.append(_err("runbook_not_passed", "runbook evidence status must be PASS", "release_evidence.runbook.status"))
        if not _safe_relative(runbook.get("path")):
            errors.append(_err("runbook_path_invalid", "runbook evidence path must be a safe relative path", "release_evidence.runbook.path"))
        if not _is_digest(runbook.get("digest")):
            errors.append(_err("runbook_digest_missing", "runbook evidence digest must be sha256:<64 lowercase hex>", "release_evidence.runbook.digest"))
        try:
            runbook_bytes = runbook_path.read_bytes()
        except OSError as exc:
            errors.append(_err("runbook_unreadable", str(exc), str(runbook_path)))
        else:
            actual_digest = _file_digest(runbook_path)
            if _is_digest(runbook.get("digest")) and actual_digest != runbook.get("digest"):
                errors.append(_err("runbook_stale", "runbook evidence digest does not match the checked-out runbook", "release_evidence.runbook.digest"))
            text = runbook_bytes.decode("utf-8", errors="replace").lower()
            if not runbook_bytes.strip():
                errors.append(_err("runbook_empty", "runbook is empty", str(runbook_path)))
            for marker in REQUIRED_RUNBOOK_MARKERS:
                if marker not in text:
                    errors.append(_err("runbook_section_missing", "runbook is missing required operational marker: %s" % marker, str(runbook_path)))

    metrics = report.get("measurements", {}).get("metrics", {}) if isinstance(report.get("measurements"), dict) else {}
    for field in ("soak_hours", "loss_count", "p99_ms"):
        if not _number(metrics.get(field)) or metrics.get(field) < 0:
            errors.append(_err("release_measurement_invalid", "G7 measurement %s must be finite and non-negative" % field, "measurements.metrics." + field))
    if _number(metrics.get("soak_hours")) and metrics.get("soak_hours") < args.min_soak_hours:
        errors.append(_err("release_soak_short", "G7 measurements.soak_hours is below the required soak minimum", "measurements.metrics.soak_hours"))
    if _number(metrics.get("loss_count")) and metrics.get("loss_count") != 0:
        errors.append(_err("release_loss_nonzero", "G7 measurements.loss_count must be zero", "measurements.metrics.loss_count"))
    soak_record = evidence.get("soak")
    if isinstance(soak_record, dict):
        if _number(soak_record.get("duration_hours")) and _number(metrics.get("soak_hours")) and soak_record.get("duration_hours") != metrics.get("soak_hours"):
            errors.append(_err("soak_duration_mismatch", "soak evidence duration_hours must equal measurements.metrics.soak_hours", "release_evidence.soak.duration_hours"))
        if _number(soak_record.get("loss_count")) and _number(metrics.get("loss_count")) and soak_record.get("loss_count") != metrics.get("loss_count"):
            errors.append(_err("soak_loss_mismatch", "soak evidence loss_count must equal measurements.metrics.loss_count", "release_evidence.soak.loss_count"))
    return errors, summary


def _effective_status(report_status: Any, errors: Sequence[Dict[str, str]]) -> str:
    if report_status == "BLOCKED":
        return "BLOCKED"
    if report_status == "NOT RUN":
        return "NOT RUN"
    if report_status == "FAIL":
        return "FAIL"
    if errors:
        return "FAIL"
    if report_status == "PASS":
        return "PASS"
    return "FAIL"


def _overall_status(gates: Dict[str, Dict[str, Any]], global_errors: Sequence[Dict[str, str]], global_blocked: Sequence[Dict[str, str]]) -> str:
    statuses = [entry["effective_status"] for entry in gates.values()]
    if any(status == "FAIL" for status in statuses) or global_errors:
        return "FAIL"
    if any(status == "BLOCKED" for status in statuses) or global_blocked:
        return "BLOCKED"
    if any(status == "NOT RUN" for status in statuses):
        return "NOT RUN"
    return "PASS"


def _human_summary(summary: Dict[str, Any]) -> str:
    lines = [
        "dnsd release report: %s" % summary["release_decision"],
        "Gates (only PASS satisfies a gate):",
    ]
    for gate_id in GATES:
        entry = summary["gates"][gate_id]
        lines.append("  %s: %-7s report=%-7s errors=%d" % (gate_id, entry["effective_status"], entry["report_status"], len(entry["errors"])))
        for error in entry["errors"][:4]:
            location = " [%s]" % error["path"] if error.get("path") else ""
            lines.append("    %s%s: %s" % (error["code"], location, error["message"]))
        if len(entry["errors"]) > 4:
            lines.append("    ... %d more errors" % (len(entry["errors"]) - 4))
    evidence = summary.get("evidence", {})
    lines.append("Release evidence: soak=%s canary=%s rollback=%s runbook=%s" % (
        evidence.get("soak", {}).get("status", "MISSING"),
        evidence.get("live_vlan_canary", {}).get("status", "MISSING"),
        evidence.get("rollback", {}).get("status", "MISSING"),
        evidence.get("runbook", {}).get("status", "MISSING"),
    ))
    if summary.get("global_errors"):
        lines.append("Global errors:")
        for error in summary["global_errors"]:
            lines.append("  %s: %s" % (error["code"], error["message"]))
    if summary.get("global_blocked"):
        lines.append("Blocked inputs:")
        for error in summary["global_blocked"]:
            lines.append("  %s: %s" % (error["code"], error["message"]))
    lines.append("PASS requires G0-G7 PASS with matching source/config digests, fresh artifacts, measured G6 samples, zero-test/negative-control checks, and complete soak/live VLAN canary/rollback/runbook evidence.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    default_manifest, default_schema, default_runbook, _ = _default_paths()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="*", type=Path, help="baseline report JSON files or directories containing them")
    parser.add_argument("--reports", action="append", type=Path, default=[], help="additional report file/directory (repeatable)")
    parser.add_argument("--report", action="append", type=Path, default=[], help="singular report file alias (repeatable)")
    parser.add_argument("--manifest", type=Path, default=default_manifest)
    parser.add_argument("--schema", type=Path, default=default_schema)
    parser.add_argument("--source-root", type=Path, help="compute and require the current source-tree digest")
    parser.add_argument("--expected-source-digest")
    parser.add_argument("--expected-config-digest")
    parser.add_argument("--expected-fixture-digest")
    parser.add_argument("--artifact-root", type=Path, help="root used to verify report artifact digests")
    parser.add_argument("--runbook", type=Path, default=default_runbook)
    parser.add_argument("--max-age-seconds", type=float)
    parser.add_argument("--now", help="UTC timestamp used for deterministic age checks")
    parser.add_argument("--min-soak-hours", type=float, default=DEFAULT_MIN_SOAK_HOURS)
    parser.add_argument("--allow-partial", action="store_true", help="inspect partial gate reports; release still cannot PASS")
    parser.add_argument("--format", choices=("human", "json", "both"), default="human")
    parser.add_argument("--json-output", "--output", dest="json_output", type=Path)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.min_soak_hours < 0 or not math.isfinite(args.min_soak_hours):
        parser.error("--min-soak-hours must be finite and non-negative")
    if args.max_age_seconds is not None and (not math.isfinite(args.max_age_seconds) or args.max_age_seconds < 0):
        parser.error("--max-age-seconds must be finite and non-negative")
    if args.now is not None and _parse_time(args.now) is None:
        parser.error("--now must be a UTC ISO-8601 timestamp")
    inputs = list(args.inputs) + list(args.reports) + list(args.report)
    if not inputs:
        parser.error("at least one report file or directory is required")

    summary: Dict[str, Any] = {
        "schema_version": 1,
        "tool": "dnsd-release-report",
        "release_decision": "BLOCKED",
        "ok": False,
        "gates": {},
        "evidence": {},
        "global_errors": [],
        "global_blocked": [],
        "warnings": [],
        "inputs": [str(path) for path in inputs],
        "allow_partial": bool(args.allow_partial),
    }
    for gate_id in GATES:
        summary["gates"][gate_id] = {
            "report_status": "NOT RUN",
            "effective_status": "NOT RUN",
            "path": None,
            "errors": [_err("gate_missing", "no report supplied for %s" % gate_id, gate_id)],
            "warnings": [],
            "source_digest": None,
            "config_digest": None,
            "fixture_digest": None,
        }
    try:
        paths = _collect_inputs(inputs)
        manifest = _load_json(args.manifest)
        schema = _load_json(args.schema)
        manifest_errors = gate.validate_manifest(manifest)
        if manifest_errors:
            summary["global_errors"].extend(manifest_errors)

        reports: Dict[str, Tuple[Path, Dict[str, Any]]] = {}
        report_errors: Dict[str, List[Dict[str, str]]] = {}
        report_warnings: Dict[str, List[Dict[str, str]]] = {}
        for path in paths:
            try:
                value = _load_json(path)
            except ReleaseInputError as exc:
                summary["global_blocked"].append(_err("report_unreadable", str(exc), str(path)))
                continue
            if not isinstance(value, dict) or value.get("gate_id") not in GATES:
                # Directory inputs commonly contain manifests/config fixtures;
                # explicitly supplied non-report JSON is still diagnosed.
                summary["warnings"].append(_warn("not_a_gate_report", "JSON input has no recognized G0-G7 gate_id and was ignored", str(path)))
                continue
            gate_id = value["gate_id"]
            if gate_id in reports:
                summary["global_errors"].append(_err("duplicate_gate_report", "more than one report for %s" % gate_id, str(path)))
                continue
            reports[gate_id] = (path, value)
            errors, warnings = gate.validate_report(value, manifest, schema, _gate_options(args))
            errors.extend(_validate_measurement_values(gate_id, value))
            if gate_id == "G0":
                initial_red = value.get("initial_red_report")
                if not isinstance(initial_red, dict):
                    errors.append(_err("initial_red_missing", "G0 requires the retained initial red report", "initial_red_report"))
                else:
                    if not _safe_relative(initial_red.get("path")):
                        errors.append(_err("initial_red_path_invalid", "initial red report path must be a safe relative path", "initial_red_report.path"))
                    if not _is_digest(initial_red.get("digest")):
                        errors.append(_err("initial_red_digest_missing", "initial red report digest is required", "initial_red_report.digest"))
                    if initial_red.get("status") != "FAIL":
                        errors.append(_err("initial_red_status_invalid", "initial red report status must be FAIL", "initial_red_report.status"))
                    if args.artifact_root and _safe_relative(initial_red.get("path")):
                        try:
                            actual_red_digest = _file_digest(args.artifact_root / initial_red["path"])
                        except OSError as exc:
                            errors.append(_err("initial_red_unreadable", str(exc), "initial_red_report.path"))
                        else:
                            if actual_red_digest != initial_red.get("digest"):
                                errors.append(_err("initial_red_stale", "initial red report digest does not match the artifact", "initial_red_report.digest"))
            report_errors[gate_id] = list(errors)
            report_warnings[gate_id] = list(warnings)

        # Require one coherent source/configuration tuple across every report.
        # Fixture sets may differ by suite; each report still carries its own
        # fixture digest and --expected-fixture-digest can pin it explicitly.
        digest_values: Dict[str, Dict[str, str]] = {"source_digest": {}, "config_digest": {}}
        for gate_id, (path, report) in reports.items():
            for field in digest_values:
                value = report.get(field)
                if not _is_digest(value):
                    report_errors.setdefault(gate_id, []).append(_err("invalid_digest", "%s must be sha256:<64 lowercase hex>" % field, field))
                    continue
                digest_values[field].setdefault(value, gate_id)
                if len(digest_values[field]) > 1:
                    report_errors[gate_id].append(_err("inconsistent_digest", "%s differs between gate reports" % field, field))

        # A G6 PASS must carry target hardware evidence; host-only benchmark
        # output is deliberately BLOCKED by bench.zig and cannot be promoted.
        if "G6" in reports:
            path, g6 = reports["G6"]
            hardware = g6.get("hardware")
            if not isinstance(hardware, dict) or hardware.get("target_verified") is not True:
                report_errors["G6"].append(_err("g6_hardware_unverified", "G6 PASS requires hardware.target_verified=true from a target-board run", "hardware.target_verified"))
            if not _nonempty(g6.get("target")):
                report_errors["G6"].append(_err("g6_target_missing", "G6 target must be recorded", "target"))

        for gate_id in GATES:
            if gate_id not in reports:
                summary["gates"][gate_id] = {
                    "report_status": "NOT RUN",
                    "effective_status": "NOT RUN",
                    "path": None,
                    "errors": [_err("gate_missing", "no report supplied for %s" % gate_id, gate_id)],
                    "warnings": [],
                    "source_digest": None,
                    "config_digest": None,
                    "fixture_digest": None,
                }
                continue
            path, report = reports[gate_id]
            errors = report_errors.get(gate_id, [])
            if gate_id == "G7":
                evidence_errors, evidence_summary = _validate_release_evidence(report, args, args.runbook, path)
                errors.extend(evidence_errors)
                summary["evidence"] = evidence_summary
            status = _effective_status(report.get("status"), errors)
            summary["gates"][gate_id] = {
                "report_status": report.get("status", "INVALID"),
                "effective_status": status,
                "path": str(path),
                "errors": errors,
                "warnings": report_warnings.get(gate_id, []),
                "source_digest": report.get("source_digest"),
                "config_digest": report.get("config_digest"),
                "fixture_digest": report.get("fixture_digest"),
                "counts": report.get("counts"),
                "measurements": report.get("measurements", {}).get("metrics", {}) if isinstance(report.get("measurements"), dict) else {},
            }

        if args.allow_partial:
            summary["global_errors"].append(_err("partial_validation", "--allow-partial was requested; release cannot PASS", "allow_partial"))
        summary["release_decision"] = _overall_status(summary["gates"], summary["global_errors"], summary["global_blocked"])
        summary["ok"] = summary["release_decision"] == "PASS"
        summary["report_count"] = len(reports)
        summary["required_gates"] = list(GATES)
        summary["negative_control_requirements"] = dict(gate.NEGATIVE_CONTROL_GATES)
        if "G7" not in reports:
            summary["evidence"] = {
                "soak": {"status": "MISSING"},
                "live_vlan_canary": {"status": "MISSING", "vlans": []},
                "rollback": {"status": "MISSING"},
                "runbook": {"status": "MISSING", "path": str(args.runbook)},
            }
    except (ReleaseInputError, gate.GateToolError, OSError) as exc:
        summary["global_blocked"].append(_err("input_blocked", str(exc)))
        summary["release_decision"] = "BLOCKED"
        summary["ok"] = False

    encoded = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if args.format == "json":
        sys.stdout.write(encoded)
    elif args.format == "both":
        sys.stderr.write(_human_summary(summary) + "\n")
        sys.stdout.write(encoded)
    else:
        sys.stdout.write(_human_summary(summary) + "\n")
    if args.json_output:
        try:
            _write_json(args.json_output, summary)
        except ReleaseInputError as exc:
            sys.stderr.write(str(exc) + "\n")
            return 2

    if summary["release_decision"] == "PASS":
        return 0
    if summary["release_decision"] == "FAIL":
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Validate dnsd suite manifests and machine-readable gate baselines.

This tool intentionally uses only the Python standard library. It does not run
Zig, network traffic, or external JSON-schema packages. The gate-check command
also runs a negative-control self-test: if an injected fault is accepted by the
validator, gate-check fails.
"""
from __future__ import annotations

import argparse
import copy
import datetime as _datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

REQUIRED_GROUPS = (
    "W01", "W02", "W03", "R01", "R02", "R03", "R04", "C01", "C02",
    "P01", "P02", "B01", "B02", "S01", "S02", "S03", "A01", "A02", "F01",
)
REQUIRED_SCENARIOS = tuple("N%02d" % i for i in range(1, 9))
REQUIRED_GATES = tuple("G%d" % i for i in range(8))
NEGATIVE_CONTROL_GATES = {
    "wrong_destination": "G2",
    "stale_success": "G1",
    "corrupted_snapshot": "G1",
    "excessive_latency": "G6",
}
CASE_ID_RE = re.compile(r"^[A-Z][0-9]{2}\.[A-Za-z0-9_.-]+$")
SUITE_ID_RE = re.compile(r"^[A-Z][0-9]{2}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
EXCLUDED_DIGEST_DIRS = {".git", ".zig-cache", "zig-out", "__pycache__", "reports", "artifacts"}


class GateToolError(Exception):
    """An input/output error, as opposed to a validation failure."""


def _err(code: str, message: str, path: str = "") -> Dict[str, str]:
    return {"code": code, "message": message, "path": path}


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _string_list(value: Any) -> bool:
    return isinstance(value, list) and all(_nonempty_string(item) for item in value)


def _unique_strings(value: Any) -> bool:
    return _string_list(value) and len(set(value)) == len(value)


def _load_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise GateToolError("missing JSON file: %s" % path) from exc
    except json.JSONDecodeError as exc:
        raise GateToolError("invalid JSON in %s: %s" % (path, exc)) from exc
    except OSError as exc:
        raise GateToolError("cannot read %s: %s" % (path, exc)) from exc


def _suite_entries(manifest: Dict[str, Any], key: str) -> List[Dict[str, Any]]:
    if not isinstance(manifest, dict):
        return []
    value = manifest.get(key, [])
    return [entry for entry in value if isinstance(entry, dict)] if isinstance(value, list) else []


def manifest_index(manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Build a tolerant index so semantic checks can report many errors at once."""
    if not isinstance(manifest, dict):
        return {"suites": {}, "cases": {}, "gates": {}, "negative_controls": {}}
    suites: Dict[str, Dict[str, Any]] = {}
    cases: Dict[str, Dict[str, Any]] = {}
    for section in ("unit_suites", "scenarios"):
        for suite in _suite_entries(manifest, section):
            suite_id = suite.get("id")
            if not isinstance(suite_id, str):
                continue
            suites[suite_id] = suite
            raw_cases = suite.get("cases", [])
            if not isinstance(raw_cases, list):
                continue
            for case in raw_cases:
                if not isinstance(case, dict) or not isinstance(case.get("id"), str):
                    continue
                cases[case["id"]] = {"suite": suite, "case": case, "section": section}
    gates: Dict[str, Dict[str, Any]] = {}
    raw_gates = manifest.get("gates", [])
    if isinstance(raw_gates, list):
        for gate in raw_gates:
            if isinstance(gate, dict) and isinstance(gate.get("id"), str):
                gates[gate["id"]] = gate
    controls: Dict[str, Dict[str, Any]] = {}
    raw_controls = manifest.get("negative_controls", [])
    if isinstance(raw_controls, list):
        for control in raw_controls:
            if isinstance(control, dict) and isinstance(control.get("id"), str):
                controls[control["id"]] = control
    return {"suites": suites, "cases": cases, "gates": gates, "negative_controls": controls}


def validate_manifest(manifest: Any) -> List[Dict[str, str]]:
    errors: List[Dict[str, str]] = []
    if not isinstance(manifest, dict):
        return [_err("manifest_not_object", "manifest must be a JSON object")]
    version = manifest.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool) or version != 1:
        errors.append(_err("manifest_version", "schema_version must be integer 1", "schema_version"))
    if manifest.get("project") != "dnsd":
        errors.append(_err("manifest_project", "project must be dnsd", "project"))

    for key, expected in (
        ("required_groups", REQUIRED_GROUPS),
        ("required_scenarios", REQUIRED_SCENARIOS),
        ("required_gates", REQUIRED_GATES),
    ):
        value = manifest.get(key)
        if not isinstance(value, list):
            errors.append(_err("required_id_list", "%s must be a unique array" % key, key))
        else:
            try:
                unique = len(set(value)) == len(value)
            except TypeError:
                unique = False
            if not unique:
                errors.append(_err("required_id_list", "%s must be a unique array" % key, key))
            elif set(value) != set(expected):
                errors.append(_err("required_id_list_mismatch", "%s does not equal the required ID set" % key, key))

    index = manifest_index(manifest)
    for section, expected in (("unit_suites", REQUIRED_GROUPS), ("scenarios", REQUIRED_SCENARIOS)):
        raw = manifest.get(section)
        if not isinstance(raw, list):
            errors.append(_err("suite_list_missing", "%s must be an array" % section, section))
            continue
        seen: set = set()
        for position, suite in enumerate(raw):
            path = "%s[%d]" % (section, position)
            if not isinstance(suite, dict):
                errors.append(_err("suite_not_object", "suite must be an object", path))
                continue
            suite_id = suite.get("id")
            if not isinstance(suite_id, str) or not SUITE_ID_RE.match(suite_id):
                errors.append(_err("invalid_suite_id", "suite ID must match ^[A-Z][0-9]{2}$", path + ".id"))
                continue
            if suite_id in seen:
                errors.append(_err("duplicate_suite_id", "duplicate suite ID %s" % suite_id, path + ".id"))
            seen.add(suite_id)
            if suite_id not in expected:
                errors.append(_err("unexpected_suite_id", "unexpected %s ID %s" % (section, suite_id), path + ".id"))
        for required in expected:
            if required not in seen:
                errors.append(_err("missing_suite_id", "required suite %s is absent" % required, section))

    raw_gates = manifest.get("gates")
    if not isinstance(raw_gates, list):
        errors.append(_err("gate_list_missing", "gates must be an array", "gates"))
        raw_gates = []
    seen_gates: set = set()
    for position, gate in enumerate(raw_gates):
        path = "gates[%d]" % position
        if not isinstance(gate, dict):
            errors.append(_err("gate_not_object", "gate must be an object", path))
            continue
        gate_id = gate.get("id")
        if gate_id not in REQUIRED_GATES:
            errors.append(_err("invalid_gate_id", "gate ID must be one of G0-G7", path + ".id"))
            continue
        if gate_id in seen_gates:
            errors.append(_err("duplicate_gate_id", "duplicate gate ID %s" % gate_id, path + ".id"))
        seen_gates.add(gate_id)
        if not _nonempty_string(gate.get("name")):
            errors.append(_err("gate_name_missing", "gate name is required", path + ".name"))
        if not _nonempty_string(gate.get("command")):
            errors.append(_err("gate_command_missing", "gate command is required", path + ".command"))
        if not _string_list(gate.get("pass_criteria")) or not gate.get("pass_criteria"):
            errors.append(_err("gate_pass_criteria_missing", "gate pass_criteria must be non-empty strings", path + ".pass_criteria"))
        if not _unique_strings(gate.get("required_suites")):
            errors.append(_err("gate_required_suites_invalid", "required_suites must be unique strings", path + ".required_suites"))
        if not isinstance(gate.get("measurements_required"), bool):
            errors.append(_err("gate_measurement_flag_invalid", "measurements_required must be boolean", path + ".measurements_required"))
        if not _unique_strings(gate.get("required_measurements")):
            errors.append(_err("gate_required_measurements_invalid", "required_measurements must be unique strings", path + ".required_measurements"))
        if not isinstance(gate.get("samples_required"), bool):
            errors.append(_err("gate_samples_flag_invalid", "samples_required must be boolean", path + ".samples_required"))
        if gate.get("measurements_required") and not gate.get("required_measurements"):
            errors.append(_err("gate_required_measurements_empty", "measurement gates must declare required metric keys", path + ".required_measurements"))
    for required in REQUIRED_GATES:
        if required not in seen_gates:
            errors.append(_err("missing_gate_id", "required gate %s is absent" % required, "gates"))

    # Validate suites, cases and gate mappings after the gate ID set is known.
    all_case_ids: set = set()
    for section in ("unit_suites", "scenarios"):
        for position, suite in enumerate(_suite_entries(manifest, section)):
            suite_id = suite.get("id", "?")
            path = "%s[%d]" % (section, position)
            gates = suite.get("gates")
            if not _unique_strings(gates) or not gates:
                errors.append(_err("suite_gates_invalid", "suite gates must be a non-empty unique array", path + ".gates"))
                gates = []
            for gate_id in gates:
                if gate_id not in REQUIRED_GATES:
                    errors.append(_err("suite_gate_unknown", "unknown gate %s" % gate_id, path + ".gates"))
            primary = suite.get("primary_gate")
            if primary not in REQUIRED_GATES:
                errors.append(_err("suite_primary_gate_invalid", "primary_gate must be G0-G7", path + ".primary_gate"))
            elif isinstance(gates, list) and primary not in gates:
                errors.append(_err("suite_primary_gate_unmapped", "primary_gate must also occur in gates", path + ".primary_gate"))
            if not _nonempty_string(suite.get("title")):
                errors.append(_err("suite_title_missing", "suite title is required", path + ".title"))
            if not _string_list(suite.get("pass_criteria")) or not suite.get("pass_criteria"):
                errors.append(_err("suite_pass_criteria_missing", "suite pass_criteria must be non-empty", path + ".pass_criteria"))
            cases = suite.get("cases")
            if not isinstance(cases, list) or not cases:
                errors.append(_err("suite_cases_empty", "every suite must have at least one case", path + ".cases"))
                continue
            for case_position, case in enumerate(cases):
                case_path = "%s.cases[%d]" % (path, case_position)
                if not isinstance(case, dict):
                    errors.append(_err("case_not_object", "case must be an object", case_path))
                    continue
                case_id = case.get("id")
                if not isinstance(case_id, str) or not CASE_ID_RE.match(case_id):
                    errors.append(_err("invalid_case_id", "case ID has an unstable format", case_path + ".id"))
                else:
                    if not case_id.startswith(str(suite_id) + "."):
                        errors.append(_err("case_suite_prefix_mismatch", "case ID must start with its suite ID", case_path + ".id"))
                    if case_id in all_case_ids:
                        errors.append(_err("duplicate_case_id", "duplicate case ID %s" % case_id, case_path + ".id"))
                    all_case_ids.add(case_id)
                if not _nonempty_string(case.get("description")):
                    errors.append(_err("case_description_missing", "case description is required", case_path + ".description"))
                case_gates = case.get("gates")
                if not _unique_strings(case_gates) or not case_gates:
                    errors.append(_err("case_gates_invalid", "case gates must be a non-empty unique array", case_path + ".gates"))
                    case_gates = []
                for gate_id in case_gates:
                    if gate_id not in REQUIRED_GATES:
                        errors.append(_err("case_gate_unknown", "unknown gate %s" % gate_id, case_path + ".gates"))
                    if isinstance(gates, list) and gate_id not in gates:
                        errors.append(_err("case_gate_not_in_suite", "case gate %s is not declared by its suite" % gate_id, case_path + ".gates"))
                if not _string_list(case.get("pass_criteria")) or not case.get("pass_criteria"):
                    errors.append(_err("case_pass_criteria_missing", "case pass_criteria must be non-empty", case_path + ".pass_criteria"))
                if "allow_skip" in case and not isinstance(case["allow_skip"], bool):
                    errors.append(_err("case_skip_flag_invalid", "allow_skip must be boolean", case_path + ".allow_skip"))

    # Gate required-suite references must point to a suite whose primary gate is this gate.
    for gate_id, gate in index["gates"].items():
        required_suites = gate.get("required_suites", [])
        if not isinstance(required_suites, list):
            continue
        for suite_id in required_suites:
            if not isinstance(suite_id, str):
                errors.append(_err("gate_required_suite_unknown", "%s references a non-string suite ID" % gate_id, "gates"))
                continue
            suite = index["suites"].get(suite_id)
            if suite is None:
                errors.append(_err("gate_required_suite_unknown", "%s references unknown suite %s" % (gate_id, suite_id), "gates"))
            elif suite.get("primary_gate") != gate_id:
                errors.append(_err("gate_required_suite_primary_mismatch", "%s is not the primary gate for %s" % (gate_id, suite_id), "gates"))

    raw_controls = manifest.get("negative_controls")
    if not isinstance(raw_controls, list):
        errors.append(_err("negative_control_list_missing", "negative_controls must be an array", "negative_controls"))
        raw_controls = []
    seen_controls: set = set()
    for position, control in enumerate(raw_controls):
        path = "negative_controls[%d]" % position
        if not isinstance(control, dict):
            errors.append(_err("negative_control_not_object", "negative control must be an object", path))
            continue
        control_id = control.get("id")
        if not isinstance(control_id, str) or control_id not in NEGATIVE_CONTROL_GATES:
            errors.append(_err("negative_control_unknown", "unknown negative control %s" % control_id, path + ".id"))
            continue
        if control_id in seen_controls:
            errors.append(_err("duplicate_negative_control", "duplicate negative control %s" % control_id, path + ".id"))
        seen_controls.add(control_id)
        if control.get("intended_gate") != NEGATIVE_CONTROL_GATES[control_id]:
            errors.append(_err("negative_control_gate_mismatch", "%s must target %s" % (control_id, NEGATIVE_CONTROL_GATES[control_id]), path + ".intended_gate"))
        if not _nonempty_string(control.get("case_id")):
            errors.append(_err("negative_control_case_missing", "negative control case_id is required", path + ".case_id"))
        if not _nonempty_string(control.get("description")):
            errors.append(_err("negative_control_description_missing", "negative control description is required", path + ".description"))
        if not _string_list(control.get("pass_criteria")) or not control.get("pass_criteria"):
            errors.append(_err("negative_control_pass_criteria_missing", "negative control pass_criteria must be non-empty", path + ".pass_criteria"))
    for control_id in NEGATIVE_CONTROL_GATES:
        if control_id not in seen_controls:
            errors.append(_err("negative_control_missing", "negative control %s is absent" % control_id, "negative_controls"))
    return errors


# ---------------------------------------------------------------------------
# Small JSON Schema subset validator (stdlib only)
# ---------------------------------------------------------------------------


def _resolve_ref(root: Dict[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        raise ValueError("only local JSON-schema refs are supported: %s" % ref)
    value: Any = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(value, dict) or part not in value:
            raise ValueError("unresolved JSON-schema ref: %s" % ref)
        value = value[part]
    return value


def _json_type_ok(instance: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(instance, dict)
    if expected == "array":
        return isinstance(instance, list)
    if expected == "string":
        return isinstance(instance, str)
    if expected == "boolean":
        return isinstance(instance, bool)
    if expected == "null":
        return instance is None
    if expected == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if expected == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    return True


def _validate_schema(instance: Any, schema: Any, root: Dict[str, Any], path: str, depth: int = 0) -> List[Dict[str, str]]:
    if depth > 100:
        return [_err("schema_depth", "JSON-schema recursion limit exceeded", path)]
    if not isinstance(schema, dict):
        return []
    if "$ref" in schema:
        try:
            target = _resolve_ref(root, schema["$ref"])
        except ValueError as exc:
            return [_err("schema_ref", str(exc), path)]
        return _validate_schema(instance, target, root, path, depth + 1)
    errors: List[Dict[str, str]] = []
    if "allOf" in schema:
        for subschema in schema["allOf"]:
            errors.extend(_validate_schema(instance, subschema, root, path, depth + 1))
    if "anyOf" in schema:
        alternatives = [_validate_schema(instance, subschema, root, path, depth + 1) for subschema in schema["anyOf"]]
        if not any(not alternative for alternative in alternatives):
            errors.append(_err("schema_anyOf", "value does not match any allowed schema", path))
    if "oneOf" in schema:
        alternatives = [_validate_schema(instance, subschema, root, path, depth + 1) for subschema in schema["oneOf"]]
        if sum(1 for alternative in alternatives if not alternative) != 1:
            errors.append(_err("schema_oneOf", "value must match exactly one allowed schema", path))
    if "type" in schema:
        expected_types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_json_type_ok(instance, expected) for expected in expected_types):
            errors.append(_err("schema_type", "expected JSON type %s" % ",".join(expected_types), path))
            return errors
    if "const" in schema and instance != schema["const"]:
        errors.append(_err("schema_const", "value does not equal the required constant", path))
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(_err("schema_enum", "value is not one of the allowed values", path))
    if isinstance(instance, dict):
        for required in schema.get("required", []):
            if required not in instance:
                errors.append(_err("schema_required", "required property %s is missing" % required, path + "." + required))
        properties = schema.get("properties", {})
        for key, value in instance.items():
            if key in properties:
                errors.extend(_validate_schema(value, properties[key], root, path + "." + key, depth + 1))
            else:
                additional = schema.get("additionalProperties", True)
                if additional is False:
                    errors.append(_err("schema_additional", "additional property %s is not allowed" % key, path + "." + key))
                elif isinstance(additional, dict):
                    errors.extend(_validate_schema(value, additional, root, path + "." + key, depth + 1))
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(_err("schema_minItems", "array has fewer than %d items" % schema["minItems"], path))
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(_err("schema_maxItems", "array has more than %d items" % schema["maxItems"], path))
        if schema.get("uniqueItems"):
            encoded = [json.dumps(item, sort_keys=True, separators=(",", ":")) for item in instance]
            if len(set(encoded)) != len(encoded):
                errors.append(_err("schema_uniqueItems", "array items must be unique", path))
        if "items" in schema:
            for index, value in enumerate(instance):
                errors.extend(_validate_schema(value, schema["items"], root, "%s[%d]" % (path, index), depth + 1))
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(_err("schema_minLength", "string is shorter than %d" % schema["minLength"], path))
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(_err("schema_maxLength", "string is longer than %d" % schema["maxLength"], path))
        if "pattern" in schema:
            try:
                if re.search(schema["pattern"], instance) is None:
                    errors.append(_err("schema_pattern", "string does not match the required pattern", path))
            except re.error as exc:
                errors.append(_err("schema_pattern_invalid", str(exc), path))
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(_err("schema_minimum", "number is below minimum", path))
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(_err("schema_maximum", "number is above maximum", path))
    return errors


def validate_baseline_schema(report: Any, schema: Dict[str, Any]) -> List[Dict[str, str]]:
    if not isinstance(schema, dict):
        return [_err("schema_not_object", "baseline schema must be a JSON object", "$schema")]
    return _validate_schema(report, schema, schema, "$", 0)


# ---------------------------------------------------------------------------
# Digests and report validation
# ---------------------------------------------------------------------------


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def compute_source_digest(root) -> str:
    """Hash sorted relative paths and file contents, excluding generated outputs."""
    root_path = Path(root)
    if root_path.is_file():
        return _file_digest(root_path)
    if not root_path.is_dir():
        raise GateToolError("source root is not a directory: %s" % root_path)
    files: List[Tuple[str, Path]] = []
    for path in root_path.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root_path)
        if any(part in EXCLUDED_DIGEST_DIRS for part in relative.parts):
            continue
        if path.suffix == ".pyc":
            continue
        files.append((relative.as_posix(), path))
    digest = hashlib.sha256(b"dnsd-source-v1\0")
    for relative, path in sorted(files, key=lambda item: item[0]):
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        digest.update(b"\0")
    return "sha256:" + digest.hexdigest()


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


def _safe_case_id(case: Any) -> str:
    return case.get("id", "?") if isinstance(case, dict) else "?"


def validate_report(report: Any, manifest: Dict[str, Any], schema: Dict[str, Any], options: Optional[Dict[str, Any]] = None) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    options = options or {}
    errors = validate_baseline_schema(report, schema)
    warnings: List[Dict[str, str]] = []
    if not isinstance(manifest, dict):
        errors.append(_err("manifest_not_object", "manifest must be a JSON object", "manifest"))
        return errors, warnings
    if not isinstance(report, dict):
        return errors, warnings
    index = manifest_index(manifest)
    raw_gate_id = report.get("gate_id")
    gate_id = raw_gate_id if isinstance(raw_gate_id, str) else None
    gate = index["gates"].get(gate_id) if gate_id is not None else None
    if gate is None:
        errors.append(_err("unknown_report_gate", "report gate_id is not declared in the manifest", "gate_id"))

    suite_ids = report.get("suite_ids", [])
    if not isinstance(suite_ids, list):
        suite_ids = []
    seen_suites: set = set()
    for suite_id in suite_ids:
        if not isinstance(suite_id, str):
            errors.append(_err("unknown_report_suite", "suite ID must be a string", "suite_ids"))
            continue
        if suite_id in seen_suites:
            errors.append(_err("duplicate_report_suite", "duplicate suite ID %s" % suite_id, "suite_ids"))
        seen_suites.add(suite_id)
        if suite_id not in index["suites"]:
            errors.append(_err("unknown_report_suite", "unknown suite ID %s" % suite_id, "suite_ids"))

    required_suites = gate.get("required_suites", []) if gate else []
    if not isinstance(required_suites, list):
        required_suites = []
    if not options.get("allow_partial"):
        for suite_id in required_suites:
            if not isinstance(suite_id, str):
                continue
            if suite_id not in seen_suites:
                errors.append(_err("missing_suite_id", "report for %s is missing required suite %s" % (gate_id, suite_id), "suite_ids"))

    cases = report.get("cases", [])
    if not isinstance(cases, list):
        cases = []
    seen_cases: set = set()
    for position, case in enumerate(cases):
        path = "cases[%d]" % position
        if not isinstance(case, dict):
            continue
        case_id = case.get("id")
        if not isinstance(case_id, str):
            continue
        if case_id in seen_cases:
            errors.append(_err("duplicate_report_case", "duplicate case ID %s" % case_id, path + ".id"))
        seen_cases.add(case_id)
        indexed = index["cases"].get(case_id)
        if indexed is None:
            errors.append(_err("unknown_report_case", "case ID %s is not in the manifest" % case_id, path + ".id"))
            continue
        expected_suite = indexed["suite"].get("id")
        if case.get("suite_id") != expected_suite:
            errors.append(_err("report_case_suite_mismatch", "%s belongs to %s, not %s" % (case_id, expected_suite, case.get("suite_id")), path + ".suite_id"))
        case_gates = case.get("gates", [])
        if isinstance(case_gates, list) and gate_id not in case_gates and not options.get("allow_partial"):
            errors.append(_err("report_case_gate_mismatch", "%s is not mapped to %s" % (case_id, gate_id), path + ".gates"))

    if not options.get("allow_partial"):
        for suite_id in required_suites:
            if not isinstance(suite_id, str):
                continue
            suite = index["suites"].get(suite_id)
            if not suite:
                continue
            for case in suite.get("cases", []):
                if isinstance(case, dict) and isinstance(case.get("id"), str) and case["id"] not in seen_cases:
                    errors.append(_err("missing_case_id", "report is missing required case %s" % case["id"], "cases"))

    counts = report.get("counts", {})
    if not isinstance(counts, dict):
        counts = {}
    total = counts.get("total")
    if total != len(cases):
        errors.append(_err("counts_case_mismatch", "counts.total must equal the number of case records", "counts.total"))
    status_keys = {"passed": "PASS", "failed": "FAIL", "skipped": "SKIP", "blocked": "BLOCKED", "not_run": "NOT RUN"}
    status_totals = {key: 0 for key in status_keys}
    for case in cases:
        if not isinstance(case, dict):
            continue
        status = case.get("status")
        for key, expected_status in status_keys.items():
            if status == expected_status:
                status_totals[key] += 1
    for key in status_keys:
        if counts.get(key) != status_totals[key]:
            errors.append(_err("counts_status_mismatch", "counts.%s does not match case statuses" % key, "counts." + key))
    if isinstance(total, int) and total != sum(status_totals.values()):
        errors.append(_err("counts_sum_mismatch", "counts.total must equal the sum of outcome counts", "counts.total"))

    # Harness/measurement-only gates have no domain case list; their evidence is
    # negative controls or measurements. Suite gates must never report zero tests.
    if gate_id in {"G1", "G2", "G3", "G4", "G5"} and (total == 0 or not cases):
        errors.append(_err("zero_tests", "suite gate contains zero test cases", "cases"))

    # Unexpected skips are never silently accepted. A suite may explicitly mark
    # a case allow_skip=true, and a reason is still required.
    manifest_case_by_id = index["cases"]
    for position, case in enumerate(cases):
        if not isinstance(case, dict) or case.get("status") != "SKIP":
            continue
        case_id = case.get("id", "?")
        indexed = manifest_case_by_id.get(case_id) if isinstance(case_id, str) else None
        allowed = bool(indexed and indexed["case"].get("allow_skip", False))
        reason = case.get("skip_reason")
        if not allowed or not _nonempty_string(reason):
            errors.append(_err("unexpected_skip", "skip for %s is not explicitly allowed with a reason" % case_id, "cases[%d].status" % position))
    raw_skips = report.get("skips", [])
    if isinstance(raw_skips, list):
        for position, skip in enumerate(raw_skips):
            if not isinstance(skip, dict):
                continue
            case_id = skip.get("id")
            indexed = manifest_case_by_id.get(case_id) if isinstance(case_id, str) else None
            if not indexed or not indexed["case"].get("allow_skip", False) or not _nonempty_string(skip.get("reason")):
                errors.append(_err("unexpected_skip", "skip entry for %s is not allowed by the manifest" % case_id, "skips[%d]" % position))

    # Only PASS satisfies a gate. Keep the original report status in the summary
    # while returning a hard validation error for FAIL/BLOCKED/NOT RUN.
    report_status = report.get("status")
    if report_status == "FAIL":
        errors.append(_err("gate_failed", "report status is FAIL", "status"))
    elif report_status == "BLOCKED":
        errors.append(_err("blocked_gate", "report status is BLOCKED", "status"))
    elif report_status == "NOT RUN":
        errors.append(_err("gate_not_run", "report status is NOT RUN", "status"))
    blocked_gates = report.get("blocked_gates", [])
    if isinstance(blocked_gates, list) and blocked_gates:
        for position, blocked in enumerate(blocked_gates):
            reason = blocked.get("reason", "blocked") if isinstance(blocked, dict) else "blocked"
            errors.append(_err("blocked_gate", str(reason), "blocked_gates[%d]" % position))
    if report_status == "PASS":
        if counts.get("failed", 0) or counts.get("blocked", 0) or counts.get("not_run", 0):
            errors.append(_err("pass_with_failures", "PASS report contains failed, blocked or not-run cases", "status"))
        for case in cases:
            if isinstance(case, dict) and isinstance(case.get("status"), str) and case.get("status") in {"FAIL", "BLOCKED", "NOT RUN"}:
                errors.append(_err("pass_with_failures", "PASS report contains a non-passing case", "status"))
                break

    # Required measurements and raw samples.
    require_measurements = bool(options.get("require_measurements")) or bool(gate and gate.get("measurements_required"))
    if require_measurements:
        measurements = report.get("measurements")
        if not isinstance(measurements, dict):
            errors.append(_err("missing_measurements", "measurement gate requires a measurements object", "measurements"))
            measurements = {}
        samples = measurements.get("samples", [])
        metrics = measurements.get("metrics", {})
        if not isinstance(samples, list):
            samples = []
        if not isinstance(metrics, dict):
            metrics = {}
        required_metrics = gate.get("required_measurements", []) if gate else []
        if not isinstance(required_metrics, list):
            required_metrics = []
        for key in required_metrics:
            if not isinstance(key, str):
                errors.append(_err("missing_measurement", "required measurement key must be a string", "measurements.metrics"))
                continue
            value = metrics.get(key)
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                errors.append(_err("missing_measurement", "required numeric measurement %s is missing" % key, "measurements.metrics." + key))
        if (gate and gate.get("samples_required")) or options.get("require_samples"):
            if not samples:
                errors.append(_err("missing_measurements", "raw measurement samples are required", "measurements.samples"))
        if not required_metrics and not samples and not metrics:
            errors.append(_err("missing_measurements", "measurements must not be empty", "measurements"))

    # Negative controls are evidence that deliberate faults were actually caught.
    raw_controls = report.get("negative_controls", [])
    if not isinstance(raw_controls, list):
        raw_controls = []
    report_controls: Dict[str, Dict[str, Any]] = {}
    for position, control in enumerate(raw_controls):
        if not isinstance(control, dict):
            continue
        control_id = control.get("id")
        if not isinstance(control_id, str):
            continue
        if control_id in report_controls:
            errors.append(_err("duplicate_negative_control", "duplicate report negative control %s" % control_id, "negative_controls[%d]" % position))
        report_controls[control_id] = control
    require_controls = bool(options.get("require_negative_controls")) or gate_id == "G0" or bool(gate and gate.get("require_negative_controls"))
    control_ids = NEGATIVE_CONTROL_GATES if require_controls else report_controls
    for control_id in control_ids:
        control = report_controls.get(control_id)
        if control is None:
            errors.append(_err("negative_control_missing", "required negative control %s is missing" % control_id, "negative_controls"))
            continue
        expected_gate = NEGATIVE_CONTROL_GATES.get(control_id)
        if expected_gate is None:
            errors.append(_err("negative_control_unknown", "unknown negative control %s" % control_id, "negative_controls"))
            continue
        if control.get("intended_gate") != expected_gate:
            errors.append(_err("negative_control_gate_mismatch", "%s must target %s" % (control_id, expected_gate), "negative_controls"))
        if control.get("injected") is not True or control.get("detected") is not True or control.get("expected_failure_observed") is not True:
            errors.append(_err("negative_control_not_caught", "negative control %s was not caught" % control_id, "negative_controls"))
        declared = index["negative_controls"].get(control_id)
        if declared and control.get("case_id") != declared.get("case_id"):
            errors.append(_err("negative_control_case_mismatch", "negative control case_id does not match manifest", "negative_controls"))

    # Digest-based and age-based stale artifact checks.
    expected_source = options.get("expected_source_digest")
    if expected_source and report.get("source_digest") != expected_source:
        errors.append(_err("stale_artifact", "source_digest does not match the expected source", "source_digest"))
    source_root = options.get("source_root")
    if source_root:
        try:
            actual_source = compute_source_digest(source_root)
        except (GateToolError, OSError) as exc:
            errors.append(_err("source_digest_unavailable", str(exc), "source_digest"))
        else:
            if report.get("source_digest") != actual_source:
                errors.append(_err("stale_artifact", "source_digest does not match source-root digest", "source_digest"))
    for field, option_name in (("fixture_digest", "expected_fixture_digest"), ("config_digest", "expected_config_digest")):
        expected = options.get(option_name)
        if expected and report.get(field) != expected:
            errors.append(_err("stale_artifact", "%s does not match expected digest" % field, field))

    artifact_root = options.get("artifact_root")
    artifacts = report.get("artifacts", [])
    if artifact_root and isinstance(artifacts, list):
        root = Path(artifact_root)
        for position, artifact in enumerate(artifacts):
            if not isinstance(artifact, dict):
                continue
            relative = artifact.get("path")
            if not isinstance(relative, str) or Path(relative).is_absolute() or ".." in Path(relative).parts or "\\" in relative:
                errors.append(_err("stale_artifact", "artifact path is not a safe relative path", "artifacts[%d].path" % position))
                continue
            path = root / relative
            try:
                actual = _file_digest(path)
            except OSError as exc:
                errors.append(_err("stale_artifact", "artifact is missing: %s" % exc, "artifacts[%d].path" % position))
            else:
                if actual != artifact.get("digest"):
                    errors.append(_err("stale_artifact", "artifact digest mismatch for %s" % relative, "artifacts[%d].digest" % position))

    max_age = options.get("max_age_seconds")
    if max_age is not None:
        environment = report.get("environment", {})
        timestamp = _parse_time(environment.get("timestamp_utc") if isinstance(environment, dict) else None)
        if timestamp is None:
            errors.append(_err("invalid_timestamp", "environment.timestamp_utc is not parseable UTC", "environment.timestamp_utc"))
        else:
            now = options.get("now")
            now_dt = _parse_time(now) if isinstance(now, str) else None
            if now_dt is None:
                now_dt = _datetime.datetime.now(_datetime.timezone.utc)
            age = (now_dt - timestamp).total_seconds()
            if age < -60:
                errors.append(_err("artifact_from_future", "artifact timestamp is in the future", "environment.timestamp_utc"))
            if age > max_age:
                errors.append(_err("stale_artifact", "artifact is older than max-age-seconds", "environment.timestamp_utc"))

    if gate_id == "G0" and "initial_red_report" not in report:
        warnings.append(_err("initial_red_missing", "G0 report does not reference the retained initial red report", "initial_red_report"))
    return errors, warnings


# ---------------------------------------------------------------------------
# Negative-control validator self-test
# ---------------------------------------------------------------------------


def _digest_zero() -> str:
    return "sha256:" + "0" * 64


def _base_report(gate_id: str = "G0") -> Dict[str, Any]:
    digest = _digest_zero()
    return {
        "schema_version": 1,
        "gate_id": gate_id,
        "run_id": "gate-self-test",
        "source_digest": digest,
        "toolchain": {"name": "zig", "version": "0.17.1", "revision": "gate-self-test"},
        "mode": "Debug",
        "target": "host",
        "fixture_digest": digest,
        "config_digest": digest,
        "seed": 0,
        "suite_ids": [],
        "counts": {"total": 0, "passed": 0, "failed": 0, "skipped": 0, "blocked": 0, "not_run": 0},
        "duration_ms": 1.0,
        "status": "PASS",
        "environment": {"os": "self-test", "arch": "host", "host": "gate.py", "ci": True, "timestamp_utc": "2026-01-01T00:00:00Z"},
        "cases": [],
        "measurements": {"samples": [], "metrics": {}},
        "negative_controls": [],
        "skips": [],
    }


def _good_g0_report(manifest: Dict[str, Any]) -> Dict[str, Any]:
    report = _base_report("G0")
    controls = []
    for control_id, gate_id in NEGATIVE_CONTROL_GATES.items():
        declared = manifest_index(manifest)["negative_controls"].get(control_id, {})
        controls.append({
            "id": control_id,
            "case_id": declared.get("case_id", "G0.negative_" + control_id),
            "intended_gate": gate_id,
            "injected": True,
            "detected": True,
            "expected_failure_observed": True,
        })
    report["negative_controls"] = controls
    return report


def _case_report(gate_id: str, case_id: str, status: str) -> Dict[str, Any]:
    report = _base_report(gate_id)
    suite_id = case_id.split(".", 1)[0]
    report["suite_ids"] = [suite_id]
    report["cases"] = [{"id": case_id, "suite_id": suite_id, "gates": [gate_id], "status": status, "duration_ms": 1.0}]
    report["counts"] = {"total": 1, "passed": int(status == "PASS"), "failed": int(status == "FAIL"), "skipped": int(status == "SKIP"), "blocked": int(status == "BLOCKED"), "not_run": int(status == "NOT RUN")}
    if status == "SKIP":
        report["cases"][0]["skip_reason"] = "self-test skip"
    return report


def run_negative_control_self_test(manifest: Dict[str, Any], schema: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Prove the validator rejects each deliberately corrupted baseline variant."""
    results: List[Dict[str, Any]] = []

    def check(name: str, report: Dict[str, Any], expected_code: str, options: Optional[Dict[str, Any]] = None) -> None:
        errors, _ = validate_report(report, manifest, schema, options or {})
        codes = [error["code"] for error in errors]
        results.append({"name": name, "caught": expected_code in codes, "expected_error": expected_code, "error_codes": codes})

    good = _good_g0_report(manifest)
    good_errors, _ = validate_report(good, manifest, schema, {})
    results.append({"name": "known_good_baseline", "caught": not good_errors, "expected_error": "valid", "error_codes": [error["code"] for error in good_errors]})

    for control_id in NEGATIVE_CONTROL_GATES:
        mutated = copy.deepcopy(good)
        for control in mutated["negative_controls"]:
            if control["id"] == control_id:
                control["detected"] = False
                control["expected_failure_observed"] = False
        check("negative_control:" + control_id, mutated, "negative_control_not_caught")

    stale = copy.deepcopy(good)
    check("stale_artifact_digest", stale, "stale_artifact", {"expected_source_digest": "sha256:" + "1" * 64})

    zero = _base_report("G1")
    check("zero_tests", zero, "zero_tests")

    missing = _base_report("G1")
    missing["suite_ids"] = ["W01"]
    check("missing_ids", missing, "missing_suite_id")

    skip = _case_report("G1", "W01.roundtrip_types", "SKIP")
    check("unexpected_skip", skip, "unexpected_skip")

    no_measurements = _base_report("G6")
    check("missing_measurements", no_measurements, "missing_measurements")

    blocked = copy.deepcopy(good)
    blocked["status"] = "BLOCKED"
    blocked["blocked_gates"] = [{"gate_id": "G0", "reason": "self-test blocked evidence"}]
    check("blocked_gate", blocked, "blocked_gate")

    pass_failure = _case_report("G1", "W01.roundtrip_types", "FAIL")
    pass_failure["status"] = "PASS"
    check("pass_with_failure", pass_failure, "pass_with_failures")
    return results


# ---------------------------------------------------------------------------
# CLI and summaries
# ---------------------------------------------------------------------------


def _default_paths() -> Tuple[Path, Path]:
    dnsd_root = Path(__file__).resolve().parent.parent
    return dnsd_root / "tests" / "suite_manifest.json", dnsd_root / "tests" / "baseline.schema.json"


def _manifest_stats(manifest: Dict[str, Any]) -> Dict[str, int]:
    index = manifest_index(manifest)
    return {"unit_suites": len(_suite_entries(manifest, "unit_suites")), "scenarios": len(_suite_entries(manifest, "scenarios")), "gates": len(index["gates"]), "cases": len(index["cases"]), "negative_controls": len(index["negative_controls"])}


def _human_summary(summary: Dict[str, Any]) -> str:
    lines = ["dnsd gate: %s" % ("PASS" if summary.get("ok") else "FAIL"), "command: %s" % summary.get("command", "?")]
    if summary.get("gate_id"):
        lines.append("gate: %s (report status: %s)" % (summary["gate_id"], summary.get("report_status", "?")))
    if "manifest" in summary:
        stats = summary["manifest"]
        lines.append("manifest: %(unit_suites)d unit suites, %(scenarios)d scenarios, %(gates)d gates, %(cases)d cases" % stats)
    if "counts" in summary:
        counts = summary["counts"]
        lines.append("counts: total=%s passed=%s failed=%s skipped=%s blocked=%s not_run=%s" % (counts.get("total"), counts.get("passed"), counts.get("failed"), counts.get("skipped"), counts.get("blocked"), counts.get("not_run")))
    if "negative_controls" in summary:
        controls = summary["negative_controls"]
        lines.append("negative controls: %s/%s caught" % (controls.get("caught"), controls.get("required")))
    if "self_test" in summary:
        self_test = summary["self_test"]
        lines.append("validator self-test: %s/%s checks caught" % (self_test.get("caught"), self_test.get("total")))
    errors = summary.get("errors", [])
    if errors:
        lines.append("errors:")
        for error in errors:
            location = (" [" + error["path"] + "]") if error.get("path") else ""
            lines.append("  - %s%s: %s" % (error["code"], location, error["message"]))
    warnings = summary.get("warnings", [])
    if warnings:
        lines.append("warnings:")
        for warning in warnings:
            location = (" [" + warning["path"] + "]") if warning.get("path") else ""
            lines.append("  - %s%s: %s" % (warning["code"], location, warning["message"]))
    return "\n".join(lines)


def _emit(summary: Dict[str, Any], output_format: str, json_output: Optional[str]) -> None:
    encoded = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if output_format == "json":
        sys.stdout.write(encoded)
    elif output_format == "both":
        sys.stderr.write(_human_summary(summary) + "\n")
        sys.stdout.write(encoded)
    else:
        sys.stdout.write(_human_summary(summary) + "\n")
    if json_output:
        try:
            Path(json_output).write_text(encoded, encoding="utf-8")
        except OSError as exc:
            raise GateToolError("cannot write JSON summary %s: %s" % (json_output, exc)) from exc


def _add_common_report_arguments(parser: argparse.ArgumentParser, default_manifest: Path, default_schema: Path) -> None:
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--manifest", type=Path, default=default_manifest)
    parser.add_argument("--schema", type=Path, default=default_schema)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--expected-source-digest")
    parser.add_argument("--expected-fixture-digest")
    parser.add_argument("--expected-config-digest")
    parser.add_argument("--artifact-root", type=Path)
    parser.add_argument("--max-age-seconds", type=float)
    parser.add_argument("--now", help="UTC timestamp used for deterministic age checks")
    parser.add_argument("--allow-partial", action="store_true", help="allow a report for a subset of a gate's required suites")
    parser.add_argument("--require-measurements", action="store_true")
    parser.add_argument("--require-samples", action="store_true")
    parser.add_argument("--require-negative-controls", action="store_true")
    parser.add_argument("--format", choices=("human", "json", "both"), default="human")
    parser.add_argument("--json-output")


def _options_from_args(args: argparse.Namespace) -> Dict[str, Any]:
    return {
        "source_root": args.source_root,
        "expected_source_digest": args.expected_source_digest,
        "expected_fixture_digest": args.expected_fixture_digest,
        "expected_config_digest": args.expected_config_digest,
        "artifact_root": args.artifact_root,
        "max_age_seconds": args.max_age_seconds,
        "now": args.now,
        "allow_partial": args.allow_partial,
        "require_measurements": args.require_measurements,
        "require_samples": args.require_samples,
        "require_negative_controls": args.require_negative_controls,
    }


def _report_summary(report: Any) -> Dict[str, Any]:
    if not isinstance(report, dict):
        return {}
    summary: Dict[str, Any] = {}
    if isinstance(report.get("gate_id"), str):
        summary["gate_id"] = report["gate_id"]
    if isinstance(report.get("status"), str):
        summary["report_status"] = report["status"]
    if isinstance(report.get("counts"), dict):
        summary["counts"] = report["counts"]
    controls = report.get("negative_controls", [])
    if isinstance(controls, list):
        caught = sum(1 for control in controls if isinstance(control, dict) and control.get("detected") is True and control.get("expected_failure_observed") is True)
        required = len(NEGATIVE_CONTROL_GATES) if report.get("gate_id") == "G0" else len(controls)
        summary["negative_controls"] = {"caught": caught, "required": required}
    return summary


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_manifest, default_schema = _default_paths()
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    manifest_parser = subparsers.add_parser("validate-manifest", help="validate suite completeness and uniqueness")
    manifest_parser.add_argument("--manifest", type=Path, default=default_manifest)
    manifest_parser.add_argument("--format", choices=("human", "json", "both"), default="human")
    manifest_parser.add_argument("--json-output")
    for command in ("validate-report", "gate-check"):
        report_parser = subparsers.add_parser(command, help="validate a baseline report" if command == "validate-report" else "run all G0 checks and validator negative controls")
        _add_common_report_arguments(report_parser, default_manifest, default_schema)
    args = parser.parse_args(argv)

    try:
        if args.command == "validate-manifest":
            manifest = _load_json(args.manifest)
            errors = validate_manifest(manifest)
            summary: Dict[str, Any] = {"tool": "dnsd-gate", "command": args.command, "ok": not errors, "manifest": _manifest_stats(manifest), "errors": errors, "warnings": []}
            _emit(summary, args.format, args.json_output)
            return 0 if not errors else 1

        manifest = _load_json(args.manifest)
        schema = _load_json(args.schema)
        report = _load_json(args.report)
        manifest_errors = validate_manifest(manifest)
        report_errors, warnings = validate_report(report, manifest, schema, _options_from_args(args))
        errors = manifest_errors + report_errors
        summary = {"tool": "dnsd-gate", "command": args.command, "ok": not errors, "manifest": _manifest_stats(manifest), "errors": errors, "warnings": warnings}
        summary.update(_report_summary(report))
        if args.command == "gate-check":
            self_test = run_negative_control_self_test(manifest, schema)
            caught = sum(1 for result in self_test if result.get("caught"))
            summary["self_test"] = {"caught": caught, "total": len(self_test), "results": self_test}
            for result in self_test:
                if not result.get("caught"):
                    summary["errors"].append(_err("negative_control_self_test_failed", "validator did not catch %s" % result["name"], "self_test"))
            summary["ok"] = not summary["errors"]
        _emit(summary, args.format, args.json_output)
        return 0 if summary["ok"] else 1
    except GateToolError as exc:
        summary = {"tool": "dnsd-gate", "command": getattr(args, "command", "?"), "ok": False, "errors": [_err("tool_io", str(exc))], "warnings": []}
        _emit(summary, getattr(args, "format", "human"), getattr(args, "json_output", None))
        return 2
    except OSError as exc:
        summary = {"tool": "dnsd-gate", "command": getattr(args, "command", "?"), "ok": False, "errors": [_err("tool_io", str(exc))], "warnings": []}
        _emit(summary, getattr(args, "format", "human"), getattr(args, "json_output", None))
        return 2


if __name__ == "__main__":
    sys.exit(main())

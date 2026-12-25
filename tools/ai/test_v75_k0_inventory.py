#!/usr/bin/env python3
"""K0.RED: python3 -B tools/ai/test_v75_k0_inventory.py -v

Append --fault drop-live, promote-probe, cpu-as-device or mixed-swiglu instead
of -v to expose an uncaught rejection on a disposable in-memory inventory.
This is a declaration audit, not linked-code reachability or a new board run.
The two attribution controls use H5's existing synthetic schema-1 profiles.
"""

import json
from functools import cache
from pathlib import Path
import re
import sys
import unittest

if __package__:
    from . import h5_gate, test_h5_gate
else:
    import h5_gate, test_h5_gate


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FIXTURE = HERE / "fixtures/v75/k0_inventory.json"
HISTORY = "8385504fa4:dsp/hexagon/hmx/hmx_ffn_impl.h"
# These functions belong to the earlier bitwise probe, not the live NUM leaf.
HISTORICAL = {"ffn_finite", "ffn_norm", "ffn_q31", "ffn_div", "ffn_silu", "ffn_swiglu"}

# Review the entire engine and DSP trees independently of the submitted rows.
# Exclude plumbing, data definitions, consumers and fixture-only units by name;
# new files are in scope by default. DSP headers with bodies count too.
NON_KERNELS = set("""
    arena.zig chat_templates.zig cpu_bench.zig cpu_topology.zig gguf.zig gguf_tests.zig
    lfm3_omni_config.zig manifest.zig omni_bench.zig omni_prompt.zig plan_scheduler_test.zig
    plan_test.zig root.zig tensor.zig tokenizer.zig utterance.zig vad_stream.zig vulkan/vk.zig
    fixtures/h5_plan/golden.zig fixtures/h5_plan/graphs.zig fixtures/h5_plan/schedules.zig
""".split())
REFERENCES = ("hmx_ffn.zig", "hmx_session_plan.zig", "quant_oracle.zig", "attention_reference.zig")
TEST_HELPERS = {
    "ops.zig": "expectClose",
    "kernels.zig": "checkContiguousRows CausalTestConvState.glu causalTestMatrix",
    "hmx_prefill.zig": "setScale readScale",
    "lfm3_audio.zig": "AudioReference.openFixture AudioReference.load AudioReference.extract testAudioModel",
    "lfm3_speech.zig": "Clock.now Values.at",
    "liquid_codec.zig": "CodecReference.openFixture CodecReference.load CodecParity.check",
    "silero_vad.zig": "Reference.openFixture Reference.load",
    "mel.zig": "expectColumns",
    "backend.zig": "checkProduct",
    "fastrpc.zig": "runThreadedShape checkThreadedParity checkNativeEdges",
    "session.zig": "Pair.attach Pair.expectUntouched detach expectHeld start expectOnly finish expectObsolete "
                   "rejectBoth rejectRange expectQuarantine expectDrain",
    "threadpool.zig": "Pool.Probe.tile Pool.Coverage.tile Pool.JobState.tile Pool.Clock.now Pool.Clock.advance "
                      "TestCounter.add TestCounter.Nested.attempt",
    "attention_reference.zig": "expectRows expectBoth main",
}

# Scan declarations, not mentions or intrinsic occurrences. Zig's formatted
# indentation disambiguates generic methods, nested structs and local jobs.
ZIG_DECL = re.compile(r"^( *)(?:(?:pub|inline|export|noinline) )*(?:fn (\w+)\(|"
                      r"const (\w+) = (?:extern )?(?:struct|union|enum|opaque)\b)")
C_DEF = re.compile(r"^(?:static[ \t]+)?(?:inline[ \t]+)?(?:__attribute__\(\(.*?\)\)\s+)?"
                   r"(?:\w+[ \t]+)+\**(?!__attribute__)(\w+)\([^;{}]*\)\s*\{", re.M)


def symbols(path):
    text = path.read_text(encoding="utf-8")
    if path.suffix != ".zig":
        text = re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)
        yield from C_DEF.findall(text)
        for width in re.findall(r"^DEFINE_HVX_NATIVE\((\d+)\)", text, re.M):
            yield f"hvx_native_{width}"
        return
    scopes = []
    helpers = TEST_HELPERS.get(path.name, "").split()
    for line in text.splitlines():
        decl = ZIG_DECL.match(line)
        if not decl:
            continue
        indent = len(decl[1])
        while scopes and scopes[-1][0] >= indent:
            scopes.pop()
        scopes.append((indent, decl[2] or decl[3]))
        if decl[2]:
            name = ".".join(scope for _, scope in scopes)
            if name not in helpers:
                yield name


@cache
def inventory_scope():
    engine = ROOT / "src/engine"
    units = [p for p in engine.rglob("*") if p.suffix in {".zig", ".comp"}
             and p.relative_to(engine).as_posix() not in NON_KERNELS]
    units.extend(p for p in (ROOT / "dsp/hexagon").rglob("*") if p.suffix in {".c", ".h"})
    units.extend(HERE / name for name in REFERENCES)
    return {(p.relative_to(ROOT).as_posix(), name) for p in units for name in symbols(p)} | {
        (HISTORY, name) for name in HISTORICAL
    }


# Shared code in the probe skeleton is not all probe-only. Only the W8
# method-6/14 path is selectable by the text graph. The rest needs an
# explicit diagnostic method/build, even if a historical board run exists.
W8_PATH = set("""
    home_hap_attr_init hmx_syncht home_hmx_probe_handle_invoke valid_range valid_buffer
    disjoint_buffers hmx_execute_layout power_down end_session profile_query profile_power
    hap_init_accumulator hap_reply publish_reply probe_gemm rows_left weight_padding clock_us
    load_x store_row max_word any_bits pack_w8_x prefetch_weights stage_w8 page_tiles packet_tiles
    issue_w8 profile_mark prefill_sync prefill_drain prefill_issue finish_w8 prefill_panels
    home_hmx_prefill_locked
""".split())
RESIDENT = set("""
    publish_phase wait_phase peek resident_product read_slot resident_main start_resident stop_resident
    copy_report drain enqueue Backend.residentStats Backend.injectReaderFault Backend.quarantine
    Backend.snapshot Backend.waitResident Backend.matmulResidentCancelable Worker.drain
""".split())


def route(source, symbol):
    if source == HISTORY:
        return "historical"
    if source.startswith("dsp/hexagon/hmx/"):
        return "opt-in" if symbol in W8_PATH else "probe-only"
    if source.endswith(("hmx_session_plan.zig", "hmx_mapping.zig")) or symbol.startswith("PackedCache."):
        return "probe-only"
    if source.startswith("tools/") or source.endswith(("/plan.zig", "/session.zig")) or symbol in {
        "projectionMetrics", "nativeDot", "strictDot",
    }:
        return "reference"
    if source.endswith(("/home_q8.c", "/fastrpc.zig")):
        return "probe-only" if symbol in RESIDENT else "opt-in"
    if "/vulkan/" in source or source.endswith(("/hmx.zig", "/hmx_prefill.zig", "/profile.zig")):
        return "opt-in"
    return "production"


# Corrected r2 *aggregate* boundaries, docs/h5-performance-investigation.md:60-89.
# In particular, 244.293 ms is a host stage, not a timing for ffn_swiglu.
MEASURED = {
    "cpu-swiglu": ("src/engine/ops.zig", "swiGlu", "cpu", 244293),
    "cpu-shortconv": ("src/engine/ops.zig", "ShortConv.glu", "cpu", 107182),
    "cpu-residual": ("src/engine/ops.zig", "add", "cpu", 12852),
    "hmx-host-finite": ("src/engine/ops.zig", "checkFinite", "cpu", 57355),
    "hmx-activation-pack": ("dsp/hexagon/hmx/hmx_gemm.c", "pack_w8_x", "cdsp", 50263),
    "hmx-weight-stage": ("dsp/hexagon/hmx/hmx_gemm.c", "stage_w8", "cdsp", 80063),
    "hmx-epilogue": ("dsp/hexagon/hmx/hmx_gemm.c", "finish_w8", "cdsp", 199297),
}
FIELDS = {"family", "source", "symbols", "callers", "route", "contract", "alternative", "evidence",
          "basis", "hypothesis", "missing"}


def require(ok, reason, detail):
    if not ok:
        raise ValueError(f"{reason}: {detail}")


def unique_object(items):
    result = dict(items)
    require(len(result) == len(items), "DuplicateKey", "JSON object")
    return result


def fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


@cache
def profile_owners(path):
    # The validated physical events contain only projections. Stage clocks
    # surround CPU ops in CausalBatch.runLayer, not those event dispatches.
    profile = test_h5_gate.profile_input({"path": path})
    report = h5_gate.validate_profile(profile)
    body = {event["path"] for event in profile["events"][:-1]}
    require(len(body) == 1 and report["stages_ms"]["swiglu"] > 0, "TraceCoverage", path)
    return {"body": body.pop(), "head": report["logits"]["head"]["path"], "swiglu": "cpu"}


def validate_inventory(record):
    require(isinstance(record, dict) and record.keys() == {
        "schema_version", "revision", "scope", "families", "trace_claims"
    } and type(record["schema_version"]) is int and record["schema_version"] == 1
        and record["revision"] == "caae365" and isinstance(record["scope"], str) and record["scope"].strip()
        and isinstance(record["families"], list), "Schema", "inventory")
    required = inventory_scope()
    seen, families = set(), set()
    for row in record["families"]:
        require(isinstance(row, dict) and row.keys() == FIELDS, "Schema", "family fields")
        for key in FIELDS - {"callers", "symbols", "basis"}:
            require(isinstance(row[key], str) and row[key].strip(), "Schema", key)
        family, source = row["family"], row["source"]
        require(family not in families, "DuplicateFamily", family)
        families.add(family)
        for key in ("callers", "symbols"):
            values = row[key]
            require(isinstance(values, list) and values and all(isinstance(s, str) and s.strip() for s in values),
                    "Schema", f"{family}.{key}")
            require(len(set(values)) == len(values), "DuplicateName", f"{family}.{key}")
        for symbol in row["symbols"]:
            item = (source, symbol)
            require(item in required, "UnknownSymbol", f"{source}:{symbol}")
            require(item not in seen, "DuplicateSymbol", f"{source}:{symbol}")
            seen.add(item)
            expected = route(source, symbol)
            require(row["route"] == expected, "RouteMismatch", f"{source}:{symbol} requires {expected}")
        level, basis = row["evidence"], row["basis"]
        require(level in {"measured", "portable", "probe-only", "unknown"}, "EvidenceLevel", family)
        require(row["hypothesis"] in {"KEEP", "SIMPLIFY", "SHARE", "SPECIALIZE", "RETIRE", "DEFER"}
                and (level != "unknown" or row["hypothesis"] == "DEFER"), "Hypothesis", family)
        require((level == "probe-only") == (row["route"] == "probe-only"), "EvidenceScope", family)
        if level == "measured":
            require(family in MEASURED and isinstance(basis, dict), "MeasurementScope", family)
            unit, anchor, device, us = MEASURED[family]
            require(source == unit and anchor in row["symbols"] and type(basis.get("aggregate_us")) is int
                    and basis == {"capture": "H5.1-r2-method14", "executed": device, "aggregate_us": us},
                    "MeasurementScope", family)
        else:
            require(isinstance(basis, str) and basis.strip(), "Schema", f"{family}.basis")
    missing = required - seen
    require(not missing, "MissingSymbol", ", ".join(f"{p}:{s}" for p, s in sorted(missing)))
    require(MEASURED.keys() <= families, "MissingFamily", sorted(MEASURED.keys() - families))
    traces = record["trace_claims"]
    require(isinstance(traces, dict) and traces.keys() == {"cpu", "hmx"}, "TraceCoverage", "H5 controls")
    for path, claims in traces.items():
        expected = profile_owners(path)
        require(isinstance(claims, dict) and claims.keys() == expected.keys(), "TraceCoverage", path)
        for stage, actual in expected.items():
            require(claims[stage] == actual, "FalseAttribution",
                    f"{path}.{stage} executed {actual}, not {claims[stage]}")


def corrupt(record, fault):
    if fault == "drop-live":
        row = next(r for r in record["families"] if "ffn_splat" in r["symbols"])
        row["symbols"].remove("ffn_splat")
    elif fault == "promote-probe":
        row = next(r for r in record["families"] if "home_hvx_pipe_tile_locked" in r["symbols"])
        row["route"] = "production"
        row["evidence"] = "portable"
    elif fault == "cpu-as-device":
        record["trace_claims"]["cpu"]["body"] = "hmx"
    elif fault == "mixed-swiglu":
        record["trace_claims"]["hmx"]["swiglu"] = "hmx"
    else:
        raise SystemExit(f"Unknown fault: {fault}")


class InventoryTests(unittest.TestCase):
    def test_inventory(self):
        validate_inventory(fixture())

    def test_false_claims(self):
        for fault, reason in (("drop-live", "MissingSymbol"), ("promote-probe", "RouteMismatch"),
                              ("cpu-as-device", "FalseAttribution"), ("mixed-swiglu", "FalseAttribution")):
            with self.subTest(fault=fault):
                record = fixture()
                corrupt(record, fault)
                with self.assertRaisesRegex(ValueError, "^" + reason + ":"):
                    validate_inventory(record)

    def test_measurement_is_not_an_activation_probe(self):
        record = fixture()
        row = next(r for r in record["families"] if r["family"] == "cpu-swiglu")
        row["basis"]["executed"] = "cdsp"
        with self.assertRaisesRegex(ValueError, "^MeasurementScope:"):
            validate_inventory(record)

    def test_schema_and_unique_owners(self):
        for key, value, reason in (("contract", "", "Schema"), ("callers", [], "Schema"),
                                   ("hypothesis", "APPROVED", "Hypothesis"), ("evidence", "device", "EvidenceLevel")):
            with self.subTest(key=key):
                record = fixture()
                record["families"][0][key] = value
                with self.assertRaisesRegex(ValueError, "^" + reason + ":"):
                    validate_inventory(record)
        for name, reason in ((None, "DuplicateFamily"), ("second-owner", "DuplicateSymbol")):
            record = fixture()
            row = record["families"][0].copy()
            if name:
                row["family"] = name
            record["families"].append(row)
            with self.assertRaisesRegex(ValueError, "^" + reason + ":"):
                validate_inventory(record)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--fault":
        damaged = fixture()
        corrupt(damaged, sys.argv[2])
        try:
            validate_inventory(damaged)
        except ValueError as error:
            raise SystemExit(f"K0 RED: {error}") from error
        raise AssertionError(f"accepted false inventory: {sys.argv[2]}")
    unittest.main()

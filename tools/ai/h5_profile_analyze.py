#!/usr/bin/env python3
"""Validate and summarize an H5.1 omni-bench --profile-out capture.

Schema 1 describes one text-model prefill. Stages and projection events must
cover 95–100% of wall time by default. The gate checks the final vocabulary
projection, a single prepack for HMX, and per-projection host/DSP telemetry.
Use --tokens with the full prompt length, not the projection tile size.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path
from typing import NoReturn


# Schema 1 fixes the units: stages and host times in ns, DSP times in us.
_PROFILE = {"schema_version", "total_ns", "stages", "conversions", "events"}
_STAGES = {
    "embedding", "layer_norm", "short_conv", "attention_core", "swiglu",
    "add", "output_norm", "schedule", "batch_bind", "other",
}
_EVENT = {"seq", "m", "k", "n", "dtype", "path", "wall_ns"}
_HMX_EVENT = _EVENT | {"hmx"}
_CONVERSION = {"bytes", "ns", "repeated"}
_HOST_TIMES = (
    "weight_copy_ns", "input_copy_ns", "rpc_wait_ns", "output_copy_ns",
    "finite_check_ns", "prepare_ns",
)
_HOST_TOTALS = _HOST_TIMES + ("rpc_calls", "prepare_calls", "host_copy_ops", "host_copy_bytes")
_HOST = {*_HOST_TOTALS, "dsp"}
_DSP_TOTALS = (
    "x_pack_us", "w_stage_us", "hmx_issue_us", "hmx_sync_us", "epilogue_us",
    "locked_total_us", "hmx_active_us", "hmx_idle_us", "sync_calls", "x_pack_calls",
    "w_stage_calls", "hmx_kernel_calls", "epilogue_calls", "panels", "slabs", "tiles",
    "x_ddr_bytes", "w_ddr_bytes", "y_ddr_bytes", "x_vtcm_bytes", "w_vtcm_bytes",
    "y_vtcm_bytes", "dma_calls", "dma_bytes",
)
_POWER = (
    "power_get_rc", "clk_freq_hz", "dcvs_enabled", "max_mips", "max_bus_bw_lo",
    "max_bus_bw_hi", "hmx_v2_rc", "hmx_v1_rc", "dcvs_rc", "requested_hmx_corner",
    "requested_perf_mode", "requested_freq_mhz",
)
_DSP_WORDS = ("profile_version",) + _DSP_TOTALS + _POWER
_DSP = {*_DSP_WORDS, "reserved"}


def fail(message: str, code: int = 2) -> NoReturn:
    print(f"h5_profile_analyze: {message}", file=sys.stderr)
    raise SystemExit(code)


def _unique_object(pairs: list) -> dict:
    record = dict(pairs)
    if len(record) != len(pairs):
        fail("duplicate JSON field in profile")
    return record


def load_profile(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except (OSError, ValueError) as exc:
        fail(f"cannot read profile {path}: {exc}")


def _fields(record: dict, expected: set, name: str, code: int = 2) -> None:
    if not isinstance(record, dict):
        fail(f"{name} must be an object", code)
    if record.keys() != expected:
        missing = sorted(expected - record.keys())
        extra = sorted(record.keys() - expected)
        fail(f"{name}: missing fields {missing}, unexpected fields {extra}", code)


def _uint(value: object, bits: int = 64) -> bool:
    # bool is an int subclass, but a JSON boolean is not a counter.
    return type(value) is int and 0 <= value < (1 << bits)


def _counters(record: dict, keys, name: str, bits: int = 64, code: int = 2) -> None:
    for key in keys:
        if not _uint(record[key], bits):
            fail(f"{name}.{key} must be an unsigned {bits}-bit integer", code)


def _record_hmx(event: dict, host: dict, dsp: dict, power_values: dict) -> None:
    name = f"events[{event['seq']}].hmx"
    detail = event["hmx"]
    _fields(detail, _HOST, name, 5)
    _counters(detail, _HOST_TOTALS, name, code=5)
    # Schema 1 retains only the last DSP reply. A multi-RPC product cannot
    # establish per-invocation power or locked time for a text projection.
    if detail["rpc_calls"] != 1 or detail["host_copy_ops"] != 3:
        fail(f"{name}: expected one RPC and three host copies (W, X, Y)", 5)
    if detail["prepare_calls"] > 1 or (not detail["prepare_calls"] and detail["prepare_ns"]):
        fail(f"{name}: inconsistent prepare_calls and prepare_ns", 5)
    if sum(detail[key] for key in _HOST_TIMES) > event["wall_ns"]:
        fail(f"{name}: host timings exceed projection wall_ns", 5)

    stats = detail["dsp"]
    _fields(stats, _DSP, f"{name}.dsp", 5)
    _counters(stats, _DSP_WORDS, f"{name}.dsp", bits=32, code=5)
    reserved = stats["reserved"]
    if not isinstance(reserved, list) or len(reserved) != 2 or not all(_uint(v, 32) for v in reserved):
        fail(f"{name}.dsp.reserved must contain two u32 words", 5)
    if stats["profile_version"] != 1:
        fail(f"{name}.dsp: unsupported profile_version", 5)
    if stats["power_get_rc"] != 0 or stats["clk_freq_hz"] == 0 or stats["dcvs_enabled"] > 1:
        fail(f"{name}.dsp: failed HAP query or invalid power_get_rc/clk_freq_hz/dcvs_enabled", 5)
    locked = stats["locked_total_us"]
    active = stats["hmx_active_us"]
    if not locked or active > locked or stats["hmx_idle_us"] != locked - active:
        fail(f"{name}.dsp: inconsistent locked_total_us, hmx_active_us or hmx_idle_us", 5)
    if detail["rpc_wait_ns"] < locked * 1000:
        fail(f"{name}: negative rpc_outside_dsp_ns", 5)

    # Live X/Y are f32. Packed W is copied once by the host but read once
    # per resident panel by the DSP. Neither count measures physical DMA.
    x_bytes = event["n"] * event["k"] * 4
    y_bytes = event["n"] * event["m"] * 4
    w_bytes = detail["host_copy_bytes"] - x_bytes - y_bytes
    if (w_bytes <= 0 or not stats["panels"] or stats["x_ddr_bytes"] != x_bytes
            or stats["y_ddr_bytes"] != y_bytes or stats["w_ddr_bytes"] != w_bytes * stats["panels"]):
        fail(f"{name}: inconsistent host_copy_bytes and logical DSP X/W/Y bytes", 5)

    for key in _HOST_TOTALS:
        host[key] += detail[key]
    for key in _DSP_TOTALS:
        dsp[key] += stats[key]
    for key in _POWER:
        power_values[key][stats[key]] += 1


def analyze(data: dict, vocab_size: int, min_coverage: float, tokens: int = 0) -> dict:
    if not _uint(tokens) or not _uint(vocab_size):
        fail("--tokens and --vocab-size must be nonnegative integers")
    if not 0 <= min_coverage <= 1:
        fail("--min-coverage must be a fraction between 0 and 1")
    _fields(data, _PROFILE, "profile")
    _counters(data, ("schema_version", "total_ns"), "profile")
    if data["schema_version"] != 1:
        fail("unsupported profile schema_version")
    total = data["total_ns"]
    if not total:
        fail("profile total_ns must be positive")
    stages = data["stages"]
    _fields(stages, _STAGES, "stages")
    _counters(stages, _STAGES, "stages")
    conversions = data["conversions"]
    if not isinstance(conversions, list):
        fail("conversions must be an array")
    for index, record in enumerate(conversions):
        name = f"conversions[{index}]"
        _fields(record, _CONVERSION, name)
        _counters(record, ("bytes", "ns"), name)
        if not record["bytes"] or not record["ns"]:
            fail(f"{name}: bytes and ns must be positive")
        if record["repeated"] is not False:
            fail(f"{name}: repeated must be false")
    if len(conversions) > 1:
        fail("repeated weight conversion in single-model capture")

    events = data["events"]
    if not isinstance(events, list) or not events:
        fail("events must be a nonempty array")
    path_counts = collections.Counter()
    path_wall = collections.Counter()
    shape_counts = collections.Counter()
    shape_wall = collections.Counter()
    dtype_counts = collections.Counter()
    host = collections.Counter()
    dsp = collections.Counter()
    power_values = collections.defaultdict(collections.Counter)
    for seq, event in enumerate(events):
        name = f"events[{seq}]"
        if not isinstance(event, dict) or event.get("path") not in ("cpu", "hvx", "hmx", "gpu"):
            fail(f"{name}: missing or invalid projection path")
        path = event["path"]
        if path == "hmx":
            _fields(event, _HMX_EVENT, name, 5)
        else:
            _fields(event, _EVENT, name)
        _counters(event, ("seq", "m", "k", "n", "wall_ns"), name)
        if event["seq"] != seq:
            fail(f"{name}: expected contiguous seq={seq}, got {event['seq']}")
        if not event["m"] or not event["k"] or not event["n"]:
            fail(f"{name}: m, k and n must be positive")
        if not isinstance(event["dtype"], str) or not event["dtype"].strip():
            fail(f"{name}: dtype must be a nonempty string")
        if path == "hmx":
            _record_hmx(event, host, dsp, power_values)
        wall = event["wall_ns"]
        path_counts[path] += 1
        path_wall[path] += wall
        shape = (event["m"], event["k"], event["n"], path)
        shape_counts[shape] += 1
        shape_wall[shape] += wall
        dtype_counts[event["dtype"]] += 1

    if path_counts["hmx"] and not conversions:
        fail("single-model HMX capture requires one prepack conversion")
    stage_sum = sum(stages.values())
    projection_sum = sum(path_wall.values())
    covered = stage_sum + projection_sum
    if covered > total:
        fail(f"wall-time attribution exceeds 100% by {covered - total} ns", 3)
    coverage = covered / total
    if coverage < min_coverage:
        fail(
            f"wall-time attribution {coverage:.4%} below gate {min_coverage:.2%} "
            f"(unaccounted {(total - covered) / 1e6:.3f} ms)",
            3,
        )

    shapes = [
        {
            "m": shape[0],
            "k": shape[1],
            "n": shape[2],
            "path": shape[3],
            "count": shape_counts[shape],
            "wall_ns": shape_wall[shape],
        }
        for shape in sorted(shape_counts, key=lambda s: (-shape_wall[s], s))
    ]

    if vocab_size > 0:
        vocab_count = sum(s["count"] for s in shapes if s["m"] == vocab_size)
        if vocab_count != 1:
            fail(f"expected exactly one {vocab_size}-row head projection, found {vocab_count}", 4)
        head = events[-1]
        if head["m"] != vocab_size or head["n"] != 1:
            fail("vocabulary projection is not the final N=1 head projection", 4)
        if any(s["m"] > vocab_size for s in shapes):
            fail("intermediate projection computes full-vocabulary rows", 4)
        logits = {
            "vocab_size": vocab_size,
            "projection_count": vocab_count,
            "head": {
                "seq": head["seq"],
                "m": head["m"],
                "k": head["k"],
                "n": head["n"],
                "path": head["path"],
                "wall_ns": head["wall_ns"],
            },
            "other_events_with_vocab_or_larger_m": 0,
        }
    else:
        logits = {"skipped": True}

    hmx = {"count": path_counts["hmx"], "wall_ns": path_wall["hmx"]}
    if hmx["count"]:
        hmx.update(
            {
                "profile_version": 1,
                "host": host,
                "dsp": dsp,
                "rpc_outside_dsp_ns": host["rpc_wait_ns"] - dsp["locked_total_us"] * 1000,
                "driver_dma": None,
                "power_values": dict(power_values),
                "host_copy_by_kind": {
                    "weight_ns": host["weight_copy_ns"],
                    "input_ns": host["input_copy_ns"],
                    "output_ns": host["output_copy_ns"],
                    "finite_check_ns": host["finite_check_ns"],
                },
            }
        )

    # CPU tiles (e.g. N=16) do not encode the length of the prompt. Infer
    # only for a uniform HMX body with an identified, separate final head.
    if not tokens and vocab_size and len(events) > 1:
        first_n = events[0]["n"]
        if all(s["path"] == "hmx" and s["n"] == first_n for s in shapes if s["m"] != vocab_size):
            tokens = first_n
    sorted_stages = sorted(stages.items(), key=lambda kv: -kv[1])
    return {
        "profile": None,
        "total_ns": total,
        "total_ms": round(total / 1e6, 3),
        "tokens": tokens or None,
        "tokens_per_s": round(tokens * 1e9 / total, 3) if tokens else None,
        "stages_ms": {k: round(v / 1e6, 3) for k, v in sorted_stages},
        "stages_pct": {k: round(v / total * 100, 3) for k, v in sorted_stages},
        "stage_sum_ns": stage_sum,
        "projection_sum_ns": projection_sum,
        "covered_ns": covered,
        "unaccounted_ns": total - covered,
        "coverage": coverage,
        "coverage_pct": round(coverage * 100, 4),
        "event_count": len(events),
        "path_counts": dict(path_counts),
        "path_wall_ns": dict(path_wall),
        "dtype_counts": dict(dtype_counts),
        "shapes": shapes,
        "logits": logits,
        "hmx": hmx,
        "conversions": {
            "count": len(conversions),
            "repeated_count": 0,
            "records": conversions,
        },
    }


def print_summary(report: dict) -> None:
    print(f"captured total: {report['total_ms']:.3f} ms")
    if report["tokens"] is None:
        print("prompt length unknown; pass --tokens to report throughput")
    else:
        print(f"prefill: {report['tokens']} tokens, {report['tokens_per_s']:.3f} tok/s")
    print(f"attribution: {report['coverage_pct']:.4f}% (unaccounted {report['unaccounted_ns'] / 1e6:.3f} ms)")
    print("stages:")
    for name, ms in report["stages_ms"].items():
        if ms == 0:
            continue
        print(f"  {name:16s} {ms:9.3f} ms {report['stages_pct'][name]:6.2f}%")
    print(f"projection events: {report['event_count']} paths={report['path_counts']}")
    for shape in report["shapes"]:
        print(
            f"  {shape['m']}x{shape['k']}x{shape['n']} {shape['path']:3s} "
            f"count={shape['count']} wall={shape['wall_ns'] / 1e6:.3f} ms"
        )
    logits = report["logits"]
    if not logits.get("skipped"):
        print(
            "logits gate: PASS "
            f"(vocab={logits['vocab_size']}, head={logits['head']}, other={logits['other_events_with_vocab_or_larger_m']})"
        )
    if report["hmx"].get("count"):
        hmx = report["hmx"]
        host = hmx["host"]
        dsp = hmx["dsp"]
        print(
            f"HMX: {hmx['count']} calls, wall {hmx['wall_ns'] / 1e6:.3f} ms, "
            f"RPC calls {host['rpc_calls']}, prepare {host['prepare_calls']}, "
            f"host copy ops {host['host_copy_ops']} bytes {host['host_copy_bytes']}, "
            f"RPC wait {host['rpc_wait_ns'] / 1e6:.3f} ms, "
            f"DSP locked {dsp['locked_total_us'] / 1000:.3f} ms, "
            f"issue-to-drain wall {dsp['hmx_active_us'] / 1000:.3f} ms, "
            f"remaining locked wall {dsp['hmx_idle_us'] / 1000:.3f} ms, "
            f"sync {dsp['sync_calls']} calls/{dsp['hmx_sync_us'] / 1000:.3f} ms, "
            f"explicit DMA1 {dsp['dma_calls']} calls/{dsp['dma_bytes']} bytes (driver DMA unknown), "
            f"RPC outside locked kernel {hmx['rpc_outside_dsp_ns'] / 1e6:.3f} ms"
        )
    print(
        f"conversions: {report['conversions']['count']} records, "
        f"repeated={report['conversions']['repeated_count']}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("--vocab-size", type=int, default=128000, help="head rows (0 skips the logits gate)")
    parser.add_argument("--min-coverage", type=float, default=0.95, help="minimum wall-time fraction (default 0.95)")
    parser.add_argument(
        "--tokens", type=int, default=0,
        help="full prefill token count; 0 infers only a uniform HMX body N. Set explicitly for tiled prompts.",
    )
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    data = load_profile(args.profile)
    report = analyze(data, args.vocab_size, args.min_coverage, args.tokens)
    report["profile"] = str(args.profile)
    print_summary(report)
    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

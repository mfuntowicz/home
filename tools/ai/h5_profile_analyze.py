#!/usr/bin/env python3
"""Validate and summarize an H5.1 omni-bench --profile-out capture.

The profiler emits one JSON object per captured prefill:
  {schema_version, total_ns, stages{...}, conversions[], events[]}
Stages and projection events are disjoint wall-time buckets. This tool
enforces the H5.1 >=95% attribution gate, verifies the single final vocabulary
projection, aggregates actual M,N,K shapes, and rolls up HMX host/DSP counters.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path


def fail(message: str, code: int = 2) -> "NoReturn":
    print(f"h5_profile_analyze: {message}", file=sys.stderr)
    raise SystemExit(code)


def load_profile(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"cannot read profile {path}: {exc}")
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        fail("unsupported or missing profile schema_version")
    for key, typ in (("events", list), ("stages", dict), ("conversions", list)):
        if not isinstance(data.get(key), typ):
            fail(f"profile missing {key} ({typ.__name__})")
    if not isinstance(data.get("total_ns"), int) or data["total_ns"] <= 0:
        fail("profile total_ns must be a positive integer")
    return data


def analyze(data: dict, vocab_size: int, min_coverage: float) -> dict:
    total = data["total_ns"]
    stages = {k: int(v) for k, v in data["stages"].items()}
    events = data["events"]
    stage_sum = sum(stages.values())
    projection_sum = sum(int(e["wall_ns"]) for e in events)
    covered = stage_sum + projection_sum
    coverage = covered / total
    if coverage < min_coverage:
        fail(
            f"wall-time attribution {coverage:.4%} below gate {min_coverage:.2%} "
            f"(unaccounted {(total - covered) / 1e6:.3f} ms)",
            3,
        )

    path_counts = collections.Counter(e["path"] for e in events)
    path_wall = collections.defaultdict(int)
    shape_counts = collections.Counter()
    shape_wall = collections.defaultdict(int)
    dtype_counts = collections.Counter()
    for event in events:
        path = event["path"]
        wall = int(event["wall_ns"])
        path_wall[path] += wall
        shape = (int(event["m"]), int(event["k"]), int(event["n"]), path)
        shape_counts[shape] += 1
        shape_wall[shape] += wall
        dtype_counts[event["dtype"]] += 1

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
        vocab_events = [e for e in events if int(e["m"]) == vocab_size]
        if len(vocab_events) != 1:
            fail(f"expected exactly one {vocab_size}-row head projection, found {len(vocab_events)}", 4)
        head = vocab_events[0]
        if int(head["n"]) != 1 or int(head["seq"]) != len(events) - 1:
            fail("vocabulary projection is not the final N=1 head projection", 4)
        other_vocab = [
            e for e in events if int(e["m"]) >= vocab_size and e is not head
        ]
        if other_vocab:
            fail("intermediate projection computes full-vocabulary rows", 4)
        logits = {
            "vocab_size": vocab_size,
            "projection_count": len(vocab_events),
            "head": {
                "seq": head["seq"],
                "m": head["m"],
                "k": head["k"],
                "n": head["n"],
                "path": head["path"],
                "wall_ns": head["wall_ns"],
            },
            "other_events_with_vocab_or_larger_m": len(other_vocab),
        }
    else:
        logits = {"skipped": True}

    hmx_events = [e for e in events if e["path"] == "hmx"]
    hmx = {
        "count": len(hmx_events),
        "wall_ns": sum(int(e["wall_ns"]) for e in hmx_events),
    }
    if hmx_events:
        host_keys = (
            "weight_copy_ns",
            "input_copy_ns",
            "rpc_wait_ns",
            "output_copy_ns",
            "finite_check_ns",
            "prepare_ns",
            "rpc_calls",
            "prepare_calls",
            "host_copy_ops",
            "host_copy_bytes",
        )
        host = {key: 0 for key in host_keys}
        dsp_keys = (
            "profile_version",
            "x_pack_us",
            "w_stage_us",
            "hmx_issue_us",
            "hmx_sync_us",
            "epilogue_us",
            "locked_total_us",
            "hmx_active_us",
            "hmx_idle_us",
            "sync_calls",
            "x_pack_calls",
            "w_stage_calls",
            "hmx_kernel_calls",
            "epilogue_calls",
            "panels",
            "slabs",
            "tiles",
            "x_ddr_bytes",
            "w_ddr_bytes",
            "y_ddr_bytes",
            "x_vtcm_bytes",
            "w_vtcm_bytes",
            "y_vtcm_bytes",
            "dma_calls",
            "dma_bytes",
            "power_get_rc",
            "clk_freq_hz",
            "dcvs_enabled",
            "max_mips",
            "max_bus_bw_lo",
            "max_bus_bw_hi",
            "hmx_v2_rc",
            "hmx_v1_rc",
            "dcvs_rc",
            "requested_hmx_corner",
            "requested_perf_mode",
            "requested_freq_mhz",
        )
        dsp = {key: 0 for key in dsp_keys}
        missing_dsp = 0
        profile_versions = collections.Counter()
        power_values = collections.defaultdict(collections.Counter)
        for event in hmx_events:
            detail = event.get("hmx")
            if not detail:
                fail(f"HMX event seq={event['seq']} missing host detail", 5)
            for key in host_keys:
                host[key] += int(detail.get(key, 0))
            stats = detail.get("dsp")
            if not stats:
                missing_dsp += 1
                continue
            profile_versions[stats.get("profile_version")] += 1
            for key in dsp_keys:
                dsp[key] += int(stats.get(key, 0))
            for key in (
                "power_get_rc",
                "clk_freq_hz",
                "dcvs_enabled",
                "max_mips",
                "max_bus_bw_lo",
                "max_bus_bw_hi",
                "hmx_v2_rc",
                "hmx_v1_rc",
                "dcvs_rc",
                "requested_hmx_corner",
                "requested_perf_mode",
                "requested_freq_mhz",
            ):
                power_values[key][int(stats.get(key, 0))] += 1
        if missing_dsp:
            fail(f"{missing_dsp} HMX events missing DSP profile stats", 5)
        if set(profile_versions) != {1}:
            fail(f"unexpected DSP profile versions: {dict(profile_versions)}", 5)
        rpc_outside_dsp_ns = host["rpc_wait_ns"] - dsp["locked_total_us"] * 1000
        hmx.update(
            {
                "host": host,
                "dsp": dsp,
                "rpc_outside_dsp_ns": rpc_outside_dsp_ns,
                "power_values": {k: dict(v) for k, v in power_values.items()},
                "host_copy_by_kind": {
                    "weight_ns": host["weight_copy_ns"],
                    "input_ns": host["input_copy_ns"],
                    "output_ns": host["output_copy_ns"],
                    "finite_check_ns": host["finite_check_ns"],
                },
            }
        )

    conversions = data["conversions"]
    repeated_conversions = sum(1 for item in conversions if item.get("repeated"))
    return {
        "profile": None,
        "total_ns": total,
        "total_ms": round(total / 1e6, 3),
        "tokens_per_s_256": round(256 / (total / 1e9), 3),
        "stages_ms": {k: round(v / 1e6, 3) for k, v in sorted(stages.items(), key=lambda kv: -kv[1])},
        "stages_pct": {k: round(v / total * 100, 3) for k, v in sorted(stages.items(), key=lambda kv: -kv[1])},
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
            "repeated_count": repeated_conversions,
            "records": conversions,
        },
    }


def print_summary(report: dict) -> None:
    print(f"captured total: {report['total_ms']:.3f} ms")
    print(f"attribution: {report['coverage_pct']:.4f}% (unaccounted {report['unaccounted_ns'] / 1e6:.3f} ms)")
    print("stages:")
    for name, ns in sorted(report["stages_ms"].items(), key=lambda kv: -kv[1]):
        if ns == 0:
            continue
        print(f"  {name:16s} {ns:9.3f} ms {report['stages_pct'][name]:6.2f}%")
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
            f"active {dsp['hmx_active_us'] / 1000:.3f} ms, "
            f"idle {dsp['hmx_idle_us'] / 1000:.3f} ms, "
            f"sync {dsp['sync_calls']} calls/{dsp['hmx_sync_us'] / 1000:.3f} ms, "
            f"DMA1 {dsp['dma_calls']} calls/{dsp['dma_bytes']} bytes, "
            f"RPC outside DSP {hmx['rpc_outside_dsp_ns'] / 1e6:.3f} ms"
        )
    print(
        f"conversions: {report['conversions']['count']} records, "
        f"repeated={report['conversions']['repeated_count']}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("--vocab-size", type=int, default=128000)
    parser.add_argument("--min-coverage", type=float, default=0.95)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    data = load_profile(args.profile)
    report = analyze(data, args.vocab_size, args.min_coverage)
    report["profile"] = str(args.profile)
    print_summary(report)
    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

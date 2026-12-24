#!/usr/bin/env python3
"""Offline LFM3-Omni stage comparisons (Python 3.11+).

Export HOME_LFM3_BACKBONE, HOME_LFM3_MMPROJ and HOME_LFM3_TOKENIZER as
absolute local paths. Run the first command on each revision, changing the
output filename to after.json for the second run. Keep hardware, CPU affinity,
model files and build options fixed. Omit --no-placement to test placement.

    zig build bench-omni -Doptimize=ReleaseFast -- --json --no-placement --threads 4 --warmup 1 --iterations 3 > before.json
    python3 tools/ai/bench_compare.py record-llama --llama-bench /path/to/llama-bench --backbone "$HOME_LFM3_BACKBONE" -o llama.json
    python3 tools/ai/bench_compare.py compare before.json after.json --llama llama.json --markdown report.md --json report.json

Add --long-prefill 4096 --long-decode 32 to both native runs and record-llama
to time 32 fixed-ID forwards with a 4096-token context already in the cache.

The reference uses llama-bench's synthetic token IDs, matching the native
prefill length and decode context length, not token contents. Optional mtmd
and TTS measurements include process startup and loading. They are NOT
compared to isolated encoder, depth or codec stages. Audio-duration,
combined audio-prefill and speech-output stages are native-only and have
no llama.cpp equivalent; comparison reports them as native-only rather
than inventing a llama.cpp comparison. See record-llama -h.

Offline checks: python3 -B -m doctest tools/ai/bench_compare.py

>>> def run(ns, engine='native'):
...     return dict(schema_version=1, engine=engine, backend='cpu', threads=4,
...                 placement_requested='default', placement_applied='default',
...                 iterations=3, warmup=1, models={'lfm3_text': {'dtype': 'Q4_0'}},
...                 stages=[dict(name='lfm3_text_prefill', status='measured',
...                              median_ns=ns, model='lfm3_text', metrics={'tokens': 9})],
...                 summary=dict(measured=1, skipped=0, statistic='median'))
>>> base, new, ref = run(120), run(60), run(90, 'llama.cpp')
>>> row = compare(base, new, ref)['stages'][0]
>>> row['baseline_speedup'], row['llama_speedup'], row['change_pct'], row['regression']
(2.0, 1.5, -50.0, False)
>>> compare(new, base)['summary']['regressions']
['lfm3_text_prefill']
>>> ref['stages'].append(dict(name='llama_tts_process', status='skipped', reason='no TTS'))
>>> ref['summary']['skipped'] = 1
>>> ref['stages'][0]['metrics']['tokens'] = 512
>>> result = compare(base, new, ref)
>>> result['stages'][0]['llama_speedup'] is None
True
>>> result['stages'][1]['missing']
{'baseline': 'absent', 'candidate': 'absent', 'llama': 'skipped: no TTS'}
>>> 'metrics differ' in markdown(result) and 'skipped: no TTS' in markdown(result)
True
>>> new['models']['lfm3_text']['dtype'] = 'Q8_0'
>>> compare(base, new)['stages'][0]['baseline_speedup'] is None
True
>>> compare(base, run(0))
Traceback (most recent call last):
...
ValueError: candidate: invalid lfm3_text_prefill.median_ns
>>> compare(base, dict(new, schema_version=True))
Traceback (most recent call last):
...
ValueError: candidate: invalid schema_version
>>> compare(base, dict(new, stages=new['stages'] * 2))
Traceback (most recent call last):
...
ValueError: candidate: duplicate stage lfm3_text_prefill
>>> compare(base, dict(new, summary=dict(measured=2, skipped=0, statistic='median')))
Traceback (most recent call last):
...
ValueError: candidate: invalid summary
>>> def extended(decode, prefill, long_decode=0):
...     record = run(100)
...     text_stage = record['stages'][0]
...     record['stages'].extend([
...         dict(text_stage, name='lfm3_text_decode_loop', metrics=dict(tokens=decode, context_tokens=9)),
...         dict(text_stage, name='lfm3_text_prefill_long', metrics=dict(tokens=prefill))])
...     if long_decode:
...         record['stages'].append(dict(text_stage, name='lfm3_text_decode_after_prefill',
...             metrics=dict(tokens=long_decode, context_tokens=prefill, prefill_tokens=prefill)))
...     record['summary']['measured'] = len(record['stages'])
...     return record
>>> compare(extended(32, 32), extended(16, 8))['summary']['unmatched']
['lfm3_text_decode_loop', 'lfm3_text_prefill_long']
>>> short = extended(16, 8)
>>> del short['stages'][1]['metrics']['context_tokens']
>>> validate(short, 'candidate')
Traceback (most recent call last):
...
ValueError: candidate: invalid lfm3_text_decode_loop.context_tokens
>>> short['stages'][1]['name'] = 'lfm3_text_decode_loop_greedy'
>>> validate(short, 'candidate')
Traceback (most recent call last):
...
ValueError: candidate: invalid lfm3_text_decode_loop_greedy.context_tokens
>>> long_run = extended(32, 16384, 16384)
>>> row = compare(extended(32, 16384, 32), long_run, dict(long_run, engine='llama.cpp'))['stages'][-1]
>>> row['baseline_speedup'] is None, row['llama_speedup']
(True, 1.0)
>>> validate(extended(32, 16384, 16385), 'candidate')
Traceback (most recent call last):
...
ValueError: candidate: invalid lfm3_text_decode_after_prefill.tokens
>>> bad = extended(32, 4096, 32)
>>> bad['stages'][-1]['metrics']['context_tokens'] = 1024
>>> validate(bad, 'candidate')
Traceback (most recent call last):
...
ValueError: candidate: invalid lfm3_text_decode_after_prefill.prefill_tokens
>>> bad['stages'][-1]['metrics']['prefill_tokens'] = 1024
>>> validate(bad, 'candidate')
Traceback (most recent call last):
...
ValueError: candidate: invalid lfm3_text_decode_after_prefill.prefill_tokens
>>> bad['stages'][-1]['metrics']['extra'] = 1
>>> validate(bad, 'candidate')
Traceback (most recent call last):
...
ValueError: candidate: invalid lfm3_text_decode_after_prefill.metrics
>>> llama_shapes(32, 4096, 32)['lfm3_text_decode_after_prefill']
(0, 32, 4096)
>>> 'lfm3_text_decode_after_prefill' in llama_shapes(32, 32768, 0)
False
>>> llama_shapes(32, 1, 32760)
Traceback (most recent call last):
...
ValueError: --long-decode must be between 0 and 32759 for --long-prefill 1
>>> raw = [dict(n_prompt=0, n_gen=1, n_depth=9, n_threads=4, n_gpu_layers=0,
...             samples_ns=[900, 12, 15], model_type='lfm3 2B Q8_0')]
>>> llama_sample(raw, (0, 1, 9), threads=4, warmup=1, iterations=2)
(13, 'lfm3 2B Q8_0')
>>> llama_sample(raw, (0, 1, 0), threads=4, warmup=1, iterations=2)
Traceback (most recent call last):
...
ValueError: llama-bench: unexpected n_depth
>>> raw[0]["n_gpu_layers"] = -1
>>> llama_sample(raw, (0, 1, 9), threads=4, warmup=1, iterations=2)
(13, 'lfm3 2B Q8_0')
>>> llama_cpu_flags("Available devices:\\n  (none)\\n")
[]
>>> llama_cpu_flags("Available devices:\\n  Vulkan0: fake GPU\\n")
['-ngl', '0', '--repack', '0']
>>> llama_media_cpu_flags("Available devices:\\n  Vulkan0: fake GPU\\n")
['-ngl', '0', '--no-repack']
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

MAX_SEQ = 32768
BASE_TOKENS = 9
LONG_DECODE_STAGE = "lfm3_text_decode_after_prefill"
MEL_SAMPLE_RATE = 16000
MEL_WINDOW = 400
MEL_HOP = 160
AUDIO_DOWNSAMPLE = 8
CODEC_SAMPLE_RATE = 24000
CODEC_FRAME_SAMPLES = 1920


def integer(value, minimum=0):
    return type(value) is int and minimum <= value < 2**64


def text(value):
    return isinstance(value, str) and bool(value.strip())


def long_decode_limit(prefill):
    return MAX_SEQ - max(BASE_TOKENS, prefill)


def stage_seconds(name, prefix, label="record"):
    """Return the 1..7 second suffix for duration stage names, else None.

    Names under a duration prefix that are not <1..7>s are malformed rather
    than non-duration stages, so reject them instead of skipping validation.
    """
    if not name.startswith(prefix):
        return None
    value = name[len(prefix):]
    if len(value) != 2 or value[0] not in "1234567" or value[1] != "s":
        raise ValueError(f"{label}: invalid duration stage {name}")
    return int(value[0])


def audio_duration_shape(seconds):
    """Return samples, mel frames and encoder positions for a nominal clip."""
    samples = seconds * MEL_SAMPLE_RATE
    frames = 1 + (samples - MEL_WINDOW + MEL_HOP - 1) // MEL_HOP
    return samples, frames, (frames + AUDIO_DOWNSAMPLE - 1) // AUDIO_DOWNSAMPLE


def speech_duration_shape(seconds):
    """Return codec frames and nominal samples for a speech-output clip."""
    frames = (seconds * CODEC_SAMPLE_RATE + CODEC_FRAME_SAMPLES - 1) // CODEC_FRAME_SAMPLES
    return frames, frames * CODEC_FRAME_SAMPLES



def native_only(name):
    """True for native stages with no llama.cpp counterpart to compare."""
    return (name in ("mel", "lfm3_audio", "liquid_codec") or
            name.startswith(("mel_", "lfm3_audio_", "lfm3_text_prefill_audio_",
                              "lfm3_speech_output_", "lfm3_depth_")))


def validate(run, label):
    """Validate schema v1 and index unique stages, retaining explicit skips."""
    def require(ok, field):
        if not ok:
            raise ValueError(f"{label}: invalid {field}")

    require(isinstance(run, dict), "record")
    require(integer(run.get("schema_version")) and run["schema_version"] == 1, "schema_version")
    require(run.get("engine") == ("llama.cpp" if label == "llama" else "native"), "engine")
    for key in ("backend", "placement_requested", "placement_applied"):
        require(text(run.get(key)), key)
    for key in ("threads", "iterations", "warmup"):
        require(integer(run.get(key), 0 if key == "warmup" else 1), key)
    require(isinstance(run.get("models"), dict), "models")
    for name, info in run["models"].items():
        require(text(name) and isinstance(info, dict), "models")
        require(integer(info.get("load_ns", 0)), f"{name}.load_ns")
        if name != "tokenizer":
            require(text(info.get("dtype")), f"{name}.dtype")

    require(isinstance(run.get("stages"), list) and run["stages"], "stages")
    stages = {}
    measured = 0
    for stage in run["stages"]:
        require(isinstance(stage, dict) and text(stage.get("name")), "stage name")
        name = stage["name"]
        if name in stages:
            raise ValueError(f"{label}: duplicate stage {name}")
        stages[name] = stage
        mel_seconds = stage_seconds(name, "mel_", label)
        audio_seconds = stage_seconds(name, "lfm3_audio_", label)
        prefill_seconds = stage_seconds(name, "lfm3_text_prefill_audio_", label)
        speech_seconds = stage_seconds(name, "lfm3_speech_output_", label)
        if stage.get("status") == "skipped":
            require(text(stage.get("reason")) and "median_ns" not in stage, f"{name}.skip")
            continue
        require(stage.get("status") == "measured", f"{name}.status")
        require(integer(stage.get("median_ns"), 1), f"{name}.median_ns")
        require(integer(stage.get("rss_bytes", 0)), f"{name}.rss_bytes")
        if "model" in stage:
            require(text(stage["model"]) and stage["model"] in run["models"], f"{name}.model")
        metrics = stage.get("metrics")
        require(isinstance(metrics, dict) and metrics, f"{name}.metrics")
        for key, value in metrics.items():
            require(text(key) and (integer(value) or text(value) or
                                   (key == "flush" and type(value) is bool)), f"{name}.{key}")
        is_decode = name in ("lfm3_text_decode", "lfm3_text_decode_loop",
                             "lfm3_text_decode_loop_greedy", LONG_DECODE_STAGE)
        if is_decode or name in ("lfm3_text_prefill", "lfm3_text_prefill_long"):
            require(stage.get("model") == "lfm3_text", f"{name}.model")
            require(integer(metrics.get("tokens"), 1), f"{name}.tokens")
            if is_decode:
                require(integer(metrics.get("context_tokens")), f"{name}.context_tokens")
        if name == LONG_DECODE_STAGE:
            context = metrics["context_tokens"]
            require(1 <= context < MAX_SEQ, f"{name}.context_tokens")
            require(integer(metrics.get("prefill_tokens"), 1) and
                    metrics["prefill_tokens"] == context, f"{name}.prefill_tokens")
            require(metrics["tokens"] <= long_decode_limit(context), f"{name}.tokens")
            require(metrics.keys() == {"tokens", "context_tokens", "prefill_tokens"}, f"{name}.metrics")
        if mel_seconds is not None or audio_seconds is not None:
            seconds = mel_seconds if mel_seconds is not None else audio_seconds
            samples, expected_frames, positions = audio_duration_shape(seconds)
            require(integer(metrics.get("audio_seconds"), 1) and
                    metrics["audio_seconds"] == seconds, f"{name}.audio_seconds")
            require(integer(metrics.get("samples"), 1) and
                    metrics["samples"] == samples, f"{name}.samples")
            require(integer(metrics.get("frames"), 1) and
                    metrics["frames"] == expected_frames, f"{name}.frames")
            require(integer(metrics.get("positions"), 1) and
                    metrics["positions"] == positions, f"{name}.positions")
            if audio_seconds is not None:
                require(stage.get("model") == "lfm3_audio", f"{name}.model")
        if prefill_seconds is not None:
            _, _, positions = audio_duration_shape(prefill_seconds)
            require(stage.get("model") == "lfm3_text", f"{name}.model")
            require(integer(metrics.get("audio_seconds"), 1) and
                    metrics["audio_seconds"] == prefill_seconds, f"{name}.audio_seconds")
            require(integer(metrics.get("tokens"), 1), f"{name}.tokens")
            require(integer(metrics.get("audio_positions"), 1) and
                    metrics["audio_positions"] == positions, f"{name}.audio_positions")
            require(integer(metrics.get("total_positions"), 1) and
                    metrics["total_positions"] == metrics["tokens"] + positions,
                    f"{name}.total_positions")
        if speech_seconds is not None:
            expected_frames, expected_samples = speech_duration_shape(speech_seconds)
            require(integer(metrics.get("audio_seconds"), 1) and
                    metrics["audio_seconds"] == speech_seconds, f"{name}.audio_seconds")
            require(integer(metrics.get("frames"), 1) and
                    metrics["frames"] == expected_frames, f"{name}.frames")
            require(integer(metrics.get("samples"), 1) and
                    metrics["samples"] == expected_samples, f"{name}.samples")
            require(integer(metrics.get("positions"), 1) and
                    metrics["positions"] == expected_frames, f"{name}.positions")
            require(integer(metrics.get("codebooks"), 1), f"{name}.codebooks")
            require(integer(metrics.get("maskgit_passes"), 1), f"{name}.maskgit_passes")
            require(integer(metrics.get("tail_samples"), 0), f"{name}.tail_samples")
            require(text(metrics.get("depth_dtype")), f"{name}.depth_dtype")
            require(text(metrics.get("codec_dtype")), f"{name}.codec_dtype")
        measured += 1
    long_decode = stages.get(LONG_DECODE_STAGE)
    long_prefill = stages.get("lfm3_text_prefill_long")
    if (long_decode and long_decode["status"] == "measured" and
            long_prefill and long_prefill["status"] == "measured"):
        require(long_decode["metrics"]["prefill_tokens"] == long_prefill["metrics"]["tokens"],
                f"{LONG_DECODE_STAGE}.prefill_tokens")
    summary = run.get("summary")
    require(isinstance(summary, dict) and summary.get("statistic") == "median" and
            integer(summary.get("measured")) and summary["measured"] == measured and
            integer(summary.get("skipped")) and summary["skipped"] == len(stages) - measured,
            "summary")
    return stages


def compare(baseline, candidate, llama=None):
    """Speedups are reference time / candidate time; never divide unmatched work."""
    runs = {"baseline": baseline, "candidate": candidate}
    if llama is not None:
        runs["llama"] = llama
    indices = {label: validate(run, label) for label, run in runs.items()}
    names = dict.fromkeys(name for stages in indices.values() for name in stages)
    rows = []
    for name in names:
        times, workloads, missing, unmatched = {}, {}, {}, {}
        for label, stages in indices.items():
            stage = stages.get(name)
            if stage is None:
                missing[label] = "native-only" if label == "llama" and native_only(name) else "absent"
            elif stage["status"] == "skipped":
                missing[label] = "skipped: " + stage["reason"]
            else:
                times[label] = stage["median_ns"]
                model = stage.get("model")
                workloads[label] = dict(metrics=stage["metrics"], model=model,
                                        dtype=runs[label]["models"].get(model, {}).get("dtype"))

        speedups = {}
        if "candidate" in times:
            for label in ("baseline", "llama"):
                if label not in times:
                    continue
                differences = [key for key, value in workloads[label].items()
                               if value != workloads["candidate"][key]]
                if differences:
                    unmatched[label] = ", ".join(differences) + " differ from candidate"
                else:
                    speedups[label] = times[label] / times["candidate"]
        change = None
        if "baseline" in speedups:
            change = 100 * (times["candidate"] - times["baseline"]) / times["baseline"]
        rows.append(dict(name=name, baseline_ns=times.get("baseline"),
                         candidate_ns=times.get("candidate"), llama_ns=times.get("llama"),
                         baseline_speedup=speedups.get("baseline"), llama_speedup=speedups.get("llama"),
                         change_pct=change, regression=None if change is None else change > 0,
                         workloads=workloads, missing=missing, unmatched=unmatched))

    return dict(schema_version=1,
                runs={label: {k: v for k, v in run.items() if k != "stages"} for label, run in runs.items()},
                stages=rows,
                summary=dict(regressions=[row["name"] for row in rows if row["regression"]],
                             unmatched=[row["name"] for row in rows
                                        if row["unmatched"] or any(
                                            label != "llama" or reason != "native-only"
                                            for label, reason in row["missing"].items())]))


def markdown(report):
    def cell(value):
        return " ".join(str(value).splitlines()).replace("|", r"\|")

    def number(value, spec="", unit=""):
        return "—" if value is None else format(value, spec) + unit

    lines = ["# Omni stage benchmark", "",
             "Median nanoseconds; speedup = reference / candidate (>1 is faster). "
             "Change is candidate latency relative to baseline. Any increase is a regression.", ""]
    for label, run in report["runs"].items():
        models = ", ".join(f"{key}={info['dtype']}" for key, info in run["models"].items() if "dtype" in info)
        lines.append(cell(f"- {label}: {run['engine']} {run['backend']}, {run['threads']} threads, "
                          f"placement {run['placement_requested']} → {run['placement_applied']}, "
                          f"warmup {run['warmup']}, iterations {run['iterations']}"
                          + (f", {models}" if models else "")))
    if "llama" in report["runs"]:
        lines.extend(["", "llama-bench uses synthetic token IDs. Process timings include startup and model loading. Native-only audio, speech and depth/codec stages have no llama.cpp equivalent."])
    lines.extend(["", "| Stage | Baseline ns | Candidate ns | llama.cpp ns | Baseline / candidate | Change | llama.cpp / candidate | Notes |",
                  "|---|---:|---:|---:|---:|---:|---:|---|"])
    for row in report["stages"]:
        notes = ["**regression**"] if row["regression"] else []
        for group in ("missing", "unmatched"):
            notes.extend(f"{label}: {reason}" for label, reason in row[group].items())
        cells = [row["name"], number(row["baseline_ns"]), number(row["candidate_ns"]),
                 number(row["llama_ns"]), number(row["baseline_speedup"], ".3f", "x"),
                 number(row["change_pct"], "+.2f", "%"), number(row["llama_speedup"], ".3f", "x"),
                 "; ".join(notes)]
        lines.append("| " + " | ".join(map(cell, cells)) + " |")
    summary = report["summary"]
    lines.extend(["", f"Regressions: {len(summary['regressions'])}. "
                  f"Stages with missing or unmatched measurements: {len(summary['unmatched'])}."])
    return "\n".join(lines) + "\n"


def median_ns(samples, warmup, iterations):
    """Match the native integer midpoint, without converting nanoseconds to float."""
    if (not isinstance(samples, list) or len(samples) != warmup + iterations or
            not all(integer(ns, 1) for ns in samples)):
        raise ValueError("invalid or incomplete timing samples")
    measured = sorted(samples[warmup:])
    return (measured[(iterations - 1) // 2] + measured[iterations // 2]) // 2


def llama_shapes(decode_tokens, long_prefill, long_decode):
    """Map each comparable text stage to llama-bench (prompt, generation, depth)."""
    if not 1 <= decode_tokens <= MAX_SEQ - BASE_TOKENS:
        raise ValueError(f"--decode-tokens must be between 1 and {MAX_SEQ - BASE_TOKENS}")
    if not 1 <= long_prefill <= MAX_SEQ:
        raise ValueError(f"--long-prefill must be between 1 and {MAX_SEQ}")
    limit = long_decode_limit(long_prefill)
    if not 0 <= long_decode <= limit:
        raise ValueError(f"--long-decode must be between 0 and {limit} for --long-prefill {long_prefill}")
    shapes = {
        "lfm3_text_prefill": (BASE_TOKENS, 0, 0),
        "lfm3_text_decode": (0, 1, BASE_TOKENS),
        "lfm3_text_decode_loop": (0, decode_tokens, BASE_TOKENS),
        "lfm3_text_prefill_long": (long_prefill, 0, 0),
    }
    if long_decode:
        shapes[LONG_DECODE_STAGE] = (0, long_decode, long_prefill)
    return shapes


def llama_sample(raw, shape, threads, warmup, iterations):
    if not isinstance(raw, list) or len(raw) != 1 or not isinstance(raw[0], dict):
        raise ValueError("llama-bench: expected one JSON result")
    row = raw[0]
    for key, expected in zip(("n_prompt", "n_gen", "n_depth", "n_threads"),
                             (*shape, threads), strict=True):
        if not integer(row.get(key)) or row[key] != expected:
            raise ValueError(f"llama-bench: unexpected {key}")
    # -1 is llama.cpp's default "auto" and is CPU-only when no accelerator is
    # listed; -ngl 0 is passed explicitly when an accelerator is present.
    if type(row.get("n_gpu_layers")) is not int or row["n_gpu_layers"] not in (-1, 0):
        raise ValueError("llama-bench: unexpected n_gpu_layers")
    model = row.get("model_type")
    if not text(model) or not model.lower().startswith("lfm3 "):
        raise ValueError("llama-bench: expected LFM3 model_type")
    return median_ns(row.get("samples_ns"), warmup, iterations), model


def has_accelerator(device_list):
    return any(
        line.strip() and "(none)" not in line and "Available devices" not in line
        for line in device_list.splitlines()
    )


def llama_cpu_flags(device_list):
    """Keep the default CPU path when no accelerator exists.

    Explicit `-ngl 0 --repack 0` is only needed to force CPU execution on a
    host that advertises accelerator devices. `-ngl 0 -dev none` with default
    repacking selects a much slower LFM3 CPU prefill path in current llama.cpp.
    """
    return ["-ngl", "0", "--repack", "0"] if has_accelerator(device_list) else []


def llama_media_cpu_flags(device_list):
    """mtmd/TTS common options use boolean `--no-repack`, not `--repack 0`."""
    return ["-ngl", "0", "--no-repack"] if has_accelerator(device_list) else []


def record_llama(args):
    """Execute local binaries directly. Never relay CLI model output or prompts."""
    if not (1 <= args.iterations <= 65535 and 0 <= args.warmup <= 65535 and
            1 <= args.threads <= 65535 and args.timeout > 0):
        raise ValueError("invalid threads, warmup, iterations or timeout")
    shapes = llama_shapes(args.decode_tokens, args.long_prefill, args.long_decode)
    if bool(args.llama_mtmd_cli) != bool(args.audio):
        raise ValueError("--llama-mtmd-cli and --audio must be supplied together")
    if (args.llama_mtmd_cli or args.llama_tts) and not args.mmproj:
        raise ValueError("--mmproj required for audio or speech")

    # Ignore ambient llama.cpp download, server, device and model options.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("LLAMA_ARG_") and k != "MTMD_BACKEND_DEVICE"}

    def invoke(command, capture=False):
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, env=env, timeout=args.timeout,
                                    stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise ValueError(f"{command[0].name} timed out") from None
        if result.returncode:
            raise ValueError(f"{command[0].name} exited with status {result.returncode}")
        return result.stdout

    threads = args.threads
    count = args.warmup + args.iterations
    devices = invoke([args.llama_bench, "--list-devices"], capture=True).decode("utf-8", errors="replace")
    common = ["-m", args.backbone, "-t", str(threads), *llama_cpu_flags(devices)]
    media_common = ["-m", args.backbone, "-t", str(threads), *llama_media_cpu_flags(devices)]
    stages = []
    model_type = None
    # Separate invocations: -d populates the KV cache outside the decode timer.
    # Discard full repetitions rather than llama-bench's partial warmup.
    for name, shape in shapes.items():
        prompt, generated, depth = shape
        command = [args.llama_bench, *common, "--no-warmup", "-o", "json", "-r", str(count),
                   "-p", str(prompt), "-n", str(generated), "-d", str(depth)]
        raw = json.loads(invoke(command, capture=True))
        ns, model = llama_sample(raw, shape, threads, args.warmup, args.iterations)
        if model_type is not None and model_type != model:
            raise ValueError("llama-bench: model_type changed between measurements")
        model_type = model
        metrics = dict(tokens=prompt) if prompt else dict(tokens=generated, context_tokens=depth)
        if name == LONG_DECODE_STAGE:
            metrics["prefill_tokens"] = depth
        stages.append(dict(name=name, status="measured", model="lfm3_text", median_ns=ns, metrics=metrics))

    def process(name, command, metrics, output=None):
        samples = []
        for _ in range(count):
            start = time.perf_counter_ns()
            invoke(command)
            samples.append(time.perf_counter_ns() - start)
            if output is not None:
                if not output.is_file() or output.stat().st_size <= 44:
                    raise ValueError("llama-tts: no audio output")
                output.unlink()
        stages.append(dict(name=name, status="measured", metrics=metrics,
                           median_ns=median_ns(samples, args.warmup, args.iterations)))

    media = [*media_common, "--offline", "--mmproj", args.mmproj, "--no-mmproj-offload", "--seed", "1"]
    if args.llama_mtmd_cli:
        process("llama_mtmd_process", [args.llama_mtmd_cli, *media, "--audio", args.audio,
                                       "-p", "Transcris cet audio.", "-n", "1"],
                dict(scope="process", max_tokens=1))
    else:
        stages.append(dict(name="llama_mtmd_process", status="skipped", reason="--llama-mtmd-cli not set"))
    if args.llama_tts:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "speech.wav"
            process("llama_tts_process", [args.llama_tts, *media, "--tts-lang", "fr",
                                          "-p", "Allume la liseuse du salon.", "-n", "24", "--output", output],
                    dict(scope="process", max_frames=24), output)
    else:
        stages.append(dict(name="llama_tts_process", status="skipped", reason="--llama-tts not set"))
    measured = sum(stage["status"] == "measured" for stage in stages)
    run = dict(schema_version=1, engine="llama.cpp", backend="cpu", threads=threads,
               placement_requested="default", placement_applied="default",
               warmup=args.warmup, iterations=args.iterations,
               models={"lfm3_text": dict(dtype=model_type.split()[-1], model_type=model_type)},
               stages=stages, summary=dict(statistic="median", measured=measured, skipped=len(stages) - measured))
    validate(run, "llama")
    return run


def local_file(value):
    path = Path(value).absolute()
    if not path.is_file() or "," in str(path):
        raise argparse.ArgumentTypeError("expected one local file (no commas)")
    return path


def emit(path, content):
    if path == "-":
        sys.stdout.write(content)
    else:
        Path(path).write_text(content, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Compare offline Omni stage benchmarks. See the module docstring for native commands.")
    commands = parser.add_subparsers(dest="command", required=True)
    cmp = commands.add_parser("compare", help="compare two native records and optionally a llama.cpp record")
    cmp.add_argument("baseline", type=Path)
    cmp.add_argument("candidate", type=Path)
    cmp.add_argument("--llama", type=Path, help="record-llama JSON, not raw llama-bench output")
    cmp.add_argument("--markdown", metavar="PATH", help="Markdown output (- for stdout, default if no outputs given)")
    cmp.add_argument("--json", metavar="PATH", help="JSON comparison output (- for stdout)")
    rec = commands.add_parser("record-llama", help="record CPU timings with local llama.cpp binaries")
    rec.add_argument("--llama-bench", type=local_file, required=True)
    rec.add_argument("--backbone", type=local_file, required=True)
    rec.add_argument("--mmproj", type=local_file, help="required for either optional CLI")
    rec.add_argument("--llama-mtmd-cli", type=local_file, help="also measure audio CLI process time")
    rec.add_argument("--audio", type=local_file, help="synthetic audio fixture for --llama-mtmd-cli")
    rec.add_argument("--llama-tts", type=local_file, help="also measure French TTS CLI process time")
    rec.add_argument("--threads", type=int, default=4)
    rec.add_argument("--warmup", type=int, default=1)
    rec.add_argument("--iterations", type=int, default=3)
    rec.add_argument("--decode-tokens", type=int, default=32, metavar="N",
                     help=f"decode loop tokens after a {BASE_TOKENS}-token context (1..{MAX_SEQ - BASE_TOKENS}, default: 32)")
    rec.add_argument("--long-prefill", type=int, default=32, metavar="P",
                     help=f"long prefill tokens (1..{MAX_SEQ}, default: 32)")
    rec.add_argument("--long-decode", type=int, default=0, metavar="N",
                     help=f"decode N tokens after --long-prefill P, excluding setup "
                          f"(0..{MAX_SEQ - BASE_TOKENS}, P + N <= {MAX_SEQ}, default: 0, disabled)")
    rec.add_argument("--timeout", type=int, default=300, help="per-process timeout in seconds (default: 300)")
    rec.add_argument("-o", "--output", default="-", help="record JSON path (default: stdout)")
    args = parser.parse_args()
    try:
        if args.command == "record-llama":
            emit(args.output, json.dumps(record_llama(args), indent=2, allow_nan=False) + "\n")
        else:
            if args.json is None and args.markdown is None:
                args.markdown = "-"
            elif args.json == args.markdown:
                raise ValueError("use distinct JSON and Markdown destinations")
            paths = [args.baseline, args.candidate]
            if args.llama is not None:
                paths.append(args.llama)
            report = compare(*(json.loads(path.read_text(encoding="utf-8")) for path in paths))
            if args.json is not None:
                emit(args.json, json.dumps(report, indent=2, allow_nan=False) + "\n")
            if args.markdown is not None:
                emit(args.markdown, markdown(report))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()

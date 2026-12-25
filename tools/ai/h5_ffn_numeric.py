"""H5.2F.NUM: dense FP32 error budgets and byte-repeatability evidence, not promotion."""

import math
from functools import lru_cache

if __package__:
    from .h5_epilogue import _number
    from .h5_ffn import _HIDDEN, _WIDTH
    from .h5_mapping import _MODEL, _TOKENS, _array, _record, _require, _same
    from .h5_session import _digest
else:
    from h5_epilogue import _number
    from h5_ffn import _HIDDEN, _WIDTH
    from h5_mapping import _MODEL, _TOKENS, _array, _record, _require, _same
    from h5_session import _digest


__all__ = ["compare_stage", "validate_output", "validate_evidence"]

# Live channels, absolute and relative limits. These are not trace parameters.
_LIMITS = {
    "ffn_norm": (_WIDTH, 1 / 512, 0.0001),
    "W1": (_HIDDEN, 1 / 32, 0.005),
    "W3": (_HIDDEN, 1 / 32, 0.005),
    "swiglu": (_HIDDEN, 1 / 16, 0.01),
    "W2": (_WIDTH, 1 / 16, 0.015),
    "post_ffn_norm": (_WIDTH, 1 / 8, 0.02),
    "residual_add": (_WIDTH, 1 / 8, 0.02),
}
_FINAL = "residual_add"
_METRICS = ("compared_words", "finite", "max_abs_error", "relative_l2", "cosine", "first_divergence")
_LAYERS = (8, *range(24))


def _bounds(stage, peak, relative, cosine):
    _, absolute_limit, relative_limit = _LIMITS[stage]
    _require(peak <= absolute_limit, "MaxAbsError " + stage)
    _require(relative <= relative_limit, "RelativeL2 " + stage)
    if stage == _FINAL:
        _require(cosine >= 0.999, "Cosine " + stage)


@lru_cache(maxsize=256)
def _decode(word, side):
    return _number(word, side)


def compare_stage(stage, cpu_rows, dsp_rows):
    """Compare complete token-major binary32 words, including signed-zero differences."""
    _require(stage in _LIMITS, "UnknownStage")
    width = _LIMITS[stage][0]
    reason = "Coverage " + stage
    tokens = len(_array(cpu_rows, reason))
    _require(tokens > 0 and len(_array(dsp_rows, reason)) == tokens, reason)
    first = zero_mismatch = None
    peak = 0.0
    rr, aa, ra, diff = [], [], [], []
    for t, (expected, observed) in enumerate(zip(cpu_rows, dsp_rows)):
        _require(len(_array(expected, reason)) == len(_array(observed, reason)) == width, reason)
        x, y = [], []
        for c, (a, b) in enumerate(zip(expected, observed)):
            try:
                x.append(_decode(a, "cpu"))
                y.append(_decode(b, "dsp"))
            except ValueError as error:
                raise ValueError(f"NonFinite {stage} {error} token={t} channel={c}") from None
            if first is None and a != b:
                first = dict(token=t, channel=c)
        # Bound temporary storage to one row; no sampling of repeated tokens.
        rr.append(math.fsum(v * v for v in x))
        aa.append(math.fsum(v * v for v in y))
        ra.append(math.fsum(a * b for a, b in zip(x, y)))
        if not rr[-1] and aa[-1] and zero_mismatch is None:
            zero_mismatch = t
        for i, b in enumerate(y):
            y[i] = abs(x[i] - b)
        peak = max(peak, max(y))
        diff.append(math.fsum(e * e for e in y))
    if zero_mismatch is not None:
        raise ValueError(f"ZeroReference {stage} token={zero_mismatch}")
    norm = math.sqrt(math.fsum(rr))
    relative = math.sqrt(math.fsum(diff)) / norm if norm else 0.0
    denominator = norm * math.sqrt(math.fsum(aa))
    # A nonzero reference with an all-zero candidate fails relative L2.
    cosine = max(-1.0, min(1.0, math.fsum(ra) / denominator)) if denominator else 1.0
    _bounds(stage, peak, relative, cosine)
    return dict(compared_words=tokens * width, finite=True, max_abs_error=peak, relative_l2=relative,
                cosine=cosine, first_divergence=first)


def _metrics(stage, row):
    _require(type(row) is dict and all(k in row for k in _METRICS), "MissingMetric " + stage)
    width = _LIMITS[stage][0]
    _require(_same(row["compared_words"], _TOKENS * width), "Coverage " + stage)
    _require(row["finite"] is True, "NonFinite " + stage)
    peak, relative, cosine = row["max_abs_error"], row["relative_l2"], row["cosine"]
    invalid = "InvalidMetric " + stage
    for value in (peak, relative, cosine):
        _require(type(value) in (float, int) and -math.inf < value < math.inf, invalid)
    _require(peak >= 0 and relative >= 0 and -1 <= cosine <= 1, invalid)
    _bounds(stage, peak, relative, cosine)
    first = row["first_divergence"]
    reason = "FirstDivergence " + stage
    if first is None:
        _require(peak == relative == 0, reason)
    else:
        _record(first, reason, {"token", "channel"})
        for name, limit in (("token", _TOKENS), ("channel", width)):
            _require(type(first[name]) is int and 0 <= first[name] < limit, reason)
    _require((peak == 0) == (relative == 0), invalid)
    return tuple(row[k] for k in _METRICS)


def validate_output(row):
    """Check one timed final observation, independently of the repeat gate."""
    metrics = _metrics(_FINAL, row)
    cpu = _digest(row.get("cpu_sha256"), "ReferenceMismatch")
    actual = _digest(row.get("output_sha256"), "OutputCoverage")
    _require((cpu == actual) == (row["first_divergence"] is None), "FirstDivergence " + _FINAL)
    return metrics


def validate_evidence(record):
    """Bind independent executions and a separate untimed stage pass to the same input."""
    _record(record, "EvidenceMismatch")
    _require(record.get("schema") == "h5.2f.numeric.v1" and record.get("kind") in ("synthetic", "device"),
             "EvidenceMismatch")
    _require(record.get("promoted", False) is False, "PromotionForbidden")
    _require(record.get("model_sha256") == _MODEL["model_sha256"], "ModelMismatch")
    _require(_same(record.get("tokens"), _TOKENS), "OutputCoverage")
    for name in ("primary", "repeat", "diagnostic"):
        sweep = _array(record.get(name), "Missing" + name.title())
        _require(len(sweep) == len(_LAYERS) and all(type(row) is dict and _same(row.get("layer"), layer)
                 for row, layer in zip(sweep, _LAYERS)), "WeightCoverage")
    primary = record["primary"]
    residual = _digest(primary[0].get("input_sha256"), "InputMismatch")
    for result, repeat, diag in zip(primary, record["repeat"], record["diagnostic"]):
        _require(all(row.get("input_sha256") == residual for row in (result, repeat, diag)), "InputMismatch")
        timed = validate_output(result)
        _require(repeat.get("cpu_sha256") == result["cpu_sha256"], "ReferenceMismatch")
        _require(repeat.get("output_sha256") == result["output_sha256"] and validate_output(repeat) == timed,
                 "RepeatMismatch")
        _require(diag.get("timed") is False, "TimedCapture")
        _require(diag.get("output_sha256") == result["output_sha256"], "DiagnosticMismatch")
        stages = _record(diag.get("stages"), "MissingDiagnostic")
        for stage in _LIMITS:
            _require(stage in stages, "MissingStage " + stage)
            observed = _metrics(stage, stages[stage])
            if stage == _FINAL:
                _require(observed == timed, "DiagnosticMismatch")
        _require(stages.keys() == _LIMITS.keys(), "DiagnosticMismatch")
    pilot, rotated = primary[0], primary[1 + _LAYERS[0]]
    _require(pilot["output_sha256"] == rotated["output_sha256"] and pilot["cpu_sha256"] == rotated["cpu_sha256"]
             and all(pilot[k] == rotated[k] for k in _METRICS), "PilotMismatch")
    for key in ("output_sha256", "cpu_sha256"):
        _require(len({row[key] for row in primary}) == 24, "WeightCoverage")
    return dict(kind=record["kind"], promoted=False, pilot_layer=_LAYERS[0], weight_sets=24,
                compared_words=sum(row["compared_words"] for row in primary), repeat_verified=True)

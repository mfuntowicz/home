"""Explain a measured S2 result including lanes beyond the first budget failure.

    python3 -B tools/ai/v75_s2_report.py OUT/run > OUT/report.json

Not an acceptance test: always run test_v75_s2_learned8.py unchanged. Report
exact parity separately from accuracy so a budget failure cannot hide an
arithmetic, transaction, routing or timing error in a later challenge.
"""

import argparse
from collections import Counter
import json
from math import sqrt
from pathlib import Path

if __package__:
    from . import capture_v75_s2 as capture
else:
    import capture_v75_s2 as capture

s2 = capture.s2


def accuracy(data, out, bounded):
    n = len(data['gate32'])
    metrics = {k: dict(max_abs=-1, sum=0., squares=0., norm=0.) for k in ('activation', 'product', 'rounded_product')}
    failed = Counter(ActivationBudget=0, ProductBudget=0, MNNBudget=0, any_budget=0)
    first = {}
    limit = s2.s0.SWEEP['max_abs_limit']
    for i, (u, g) in enumerate(zip(map(s2.single, data['up32']), map(s2.single, data['gate32']), strict=True)):
        uh, gh, y, z = (s2.half(out[k][i]) for k in ('up16', 'gate16', 'silu16', 'product16'))
        exact = s2.s0.fp64(g)
        target = s2.s0.fp64(gh)
        rounded = uh * target
        for k, actual, ref in (('activation', y, target), ('product', z, u * exact), ('rounded_product', z, rounded)):
            metric = metrics[k]
            error = actual - ref
            metric['sum'] += error
            metric['squares'] += error * error
            metric['norm'] += ref * ref
            if abs(error) > metric['max_abs']:
                metric.update(max_abs=abs(error), lane=i, up32=hex(data['up32'][i]), gate32=hex(data['gate32'][i]),
                              observed=actual, reference=ref)
        conversion = abs(u - uh) * abs(exact) + 1.5 * abs(uh) * abs(g - gh)
        activation = abs(uh) * limit
        last = max(2 ** -25, (abs(rounded) + activation) * 2 ** -11)
        violations = dict(ActivationBudget=abs(y - target) > limit,
                          ProductBudget=abs(z - rounded) > activation + last or abs(z - u * exact) > conversion + activation + last,
                          MNNBudget=False)
        # Only the exact MNN grid gets the fixed product cap.
        if bounded:
            violations['MNNBudget'] = abs(z - u * exact) > s2.s0.BOUNDED['max_abs_limit']
        failed['any_budget'] += any(violations.values())
        for k, bad in violations.items():
            if bad:
                failed[k] += 1
                if k not in first:
                    first[k] = dict(lane=i, up32=hex(data['up32'][i]), gate32=hex(data['gate32'][i]),
                                    words={field: hex(column[i]) for field, column in out.items()},
                                    activation_error=abs(y - target), product_error=abs(z - u * exact))
    for metric in metrics.values():
        metric['bias'] = metric.pop('sum') / n
        norm = metric.pop('norm')
        squares = metric.pop('squares')
        metric['relative_l2'] = sqrt(squares / norm) if norm else None
    return dict(lanes=n, failed=failed, first=first, **metrics)


def report(dest):
    pins = s2.wire.capture.load(dest / 'pins.json')
    ref = s2.reference(dest / 'reference.json', pins)
    record = s2.wire.capture.load(dest / 'trace.json')
    codegen = s2.wire.capture.load(dest / 'codegen.json')
    s2.same(capture.build.digest(dest / 'linked.asm'), pins['build']['disassembly_sha256'], 'linked assembly')
    s2.same(capture.build.digest(dest / 'h5-session-build.txt'), pins['build']['build_id'], 'build ID')
    raw = [json.loads(line) for line in (dest / 'candidate.jsonl').read_text().splitlines()]
    decoded = capture.decode(s2.request(), raw, (dest / 'candidate.request.bin').read_bytes(),
                             (dest / 'candidate.reply.bin').read_bytes(), pins['build'], codegen['paths'])
    s2.same(record, decoded, 'normalized/raw mismatch')
    s2.check_dispatch(record['dispatch'])
    s2.same(record['lookup'], s2.CASE['lookup'], 'lookup')
    s2.same(record['paths'], s2.s1.CASE['codegen']['paths'], 'arithmetic')
    s2.same(record['tables'], {k: v.hex() for k, v in s2.s0.api.validate_provenance(s2.s0.MNN).items()}, 'tables')
    panels, consumed = {}, {}
    failed, statuses = Counter(), Counter()
    columns = s2.s0.Lane._fields + ('mul_q16', 'add_q16', 'product_q16')
    for row, (name, arm, data) in zip(record['rows'], s2.panels(), strict=True):
        if arm == s2.SELECTOR:
            lanes = zip(map(s2.single, data['up32']), map(s2.single, data['gate32']), strict=True)
            expected = s2.columns(columns, (s2.qlane(u, g, ref) for u, g in lanes))
            panels[name] = accuracy(data, row['outputs'], name == 'mnn')
            failed.update(panels[name]['failed'])
        else:
            expected = s2.control(arm, data, ref)
        s2.check_row(row, name, arm, data, expected)
        if name.startswith('matched-'):
            consumed[arm] = s2.digest(expected['out32'])
    for row, spec in zip(record['failures'], s2.failures(), strict=True):
        s2.check_failure(row, *spec)
        statuses[row['outputs']['status']] += 1
    s2.check_runs(record['runs'], s2.matched(), consumed)
    times = [dict(arm=r['route']['requested'], iteration=r['iteration'], restore_us=r['restore_end'] - r['restore_begin'],
                  kernel_us=r['kernel_end'] - r['kernel_begin']) for r in record['runs']]
    return dict(promoted=False, trace_sha256=capture.build.digest(dest / 'trace.json'),
                primitive_inputs={k: len(ref[k]) for k in ('affine', 'product')},
                exact_candidate_lanes=sum(p['lanes'] for p in panels.values()), exact_columns=columns,
                exact_rows=len(record['rows']), rejections=statuses, locked_observations=len(record['lock']['events']),
                failed_budget_checks=failed, times=times, panels=panels)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    print(json.dumps(report(parser.parse_args().capture), indent=2, allow_nan=False))

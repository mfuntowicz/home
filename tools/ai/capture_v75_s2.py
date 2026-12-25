#!/usr/bin/env python3
"""Capture S2. Build the independent reference before requesting learned8.

    tools/ai/build_h5_session_probes.sh OUT/build
    python3 -B tools/ai/v75_s2_reference.py --s1 APPROVED-S1-BUILD --out OUT/primitives
    python3 -B tools/ai/capture_v75_s2.py --build OUT/build --primitives OUT/primitives --out OUT/run
    python3 -B tools/ai/test_v75_s2_learned8.py --capture OUT/run/trace.json --pins OUT/run/pins.json --reference OUT/run/reference.json -v

A complete capture is not an acceptance decision. The unchanged replay gates
arithmetic, independent FP64 budgets, controls, failure atomicity and timing.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import shlex
import struct
import subprocess

if __package__:
    from . import build_v75_s1_probe as build, test_v75_s2_learned8 as s2, v75_k1_capture as k1
else:
    import build_v75_s1_probe as build, test_v75_s2_learned8 as s2, v75_k1_capture as k1

require, same, wire = s2.require, s2.same, s2.wire
IDS = {'ffn': 3, s2.SELECTOR: 5, s2.CONVERTED: 6, s2.ROUNDTRIP: 7}
SELECTED = {0: None, 3: s2.STRICT, 5: s2.SELECTOR, 6: s2.CONVERTED, 7: s2.ROUNDTRIP}
STATUS = ('OK', 'Unsupported', 'Cancelled', 'NonFinite', 'HalfOverflow')
PHASE = ('commit', 'selection', 'checkpoint', 'original', 'narrow', 'product', 'returned')
HEADER = struct.Struct('<22I5Q')
TIMES = ('restore_begin', 'restore_end', 'kernel_begin', 'kernel_end', 'consumed_at')
COLUMNS = {3: ['silu32'], 5: ['up16', 'gate16', 'state', 'segment', 'silu16', 'product16', 'mul_q16', 'add_q16', 'product_q16'],
           6: ['up16', 'gate16', 'product16', 'silu32'], 7: ['up16', 'gate16', 'gate_wide32']}
NONE = 0xffffffff


def save(path, data):
    with path.open('x') as out:
        json.dump(data, out, separators=(',', ':'), allow_nan=False)


def codegen(directory, dest):
    manifest = directory / 'h5-session-build.txt'
    expected = k1.pins(manifest)
    for key, name in k1.BINS.items():
        same(build.digest(directory / name), expected[key], 'stale ' + name)
    (dest / manifest.name).write_bytes(manifest.read_bytes())
    asm = dest / 'linked.asm'
    with asm.open('xb') as f:
        subprocess.run([build.OBJDUMP, '--mcpu=hexagonv75', '--mattr=+hvxv75,+hvx-length128b,+hvx-ieee-fp,+hmx',
                        '-d', '--no-show-raw-insn', build.SKEL], cwd=directory, check=True, stdout=f)
    header = Path(subprocess.check_output([build.CLANG, '-print-resource-dir'], text=True).strip()) / 'include/hvx_hexagon_protos.h'
    same(build.digest(header), build.HEADER_SHA, 'wrong HVX header')
    _, ops = build.header_ops(header.read_text())
    text = asm.read_text()

    def body(name):
        return text.split(f' <{name}>:\n')[1].split('\n\n')[0]

    wrapper = body('hs_run')
    require(not re.search(r'\b(?:v\d+|vmem|q\d+)\b', wrapper) and
            all(f'<{symbol}>' in wrapper for symbol in ('hs_s2', 'qurt_hvx_lock@plt', 'qurt_hvx_unlock@plt')),
            'missing locked diagnostic')
    require('<s2_transaction>' in body('hs_s2') and '<s2_learned8>' in body('s2_transaction') and
            '<s2_control>' in body('s2_transaction') and '<s2_strict>' in body('s2_control') and
            '<ffn_swiglu>' in body('hs_ffn'), 'wrong call path')
    leaf = re.sub(r'\s+', '', body('s2_learned8'))
    paths = {}
    for name, instructions in s2.s1.CASE['codegen']['paths'].items():
        paths[name] = []
        for syntax in instructions:
            require(syntax in ops.values(), 'missing intrinsic ' + syntax)
            pattern = re.sub('Vdd|Vd|Vu|Vv|Qd|Qt|Rt', lambda m: m[0][0].lower() + (r'\d+:\d+' if m[0] == 'Vdd' else r'\d+'),
                             re.escape(syntax))
            require(re.search(pattern, leaf), 'missing linked instruction ' + syntax)
            paths[name].append(syntax)
    lookups = re.findall(r'v\d+:(\d+)\.h=vlut16\(v\d+\.b,v\d+\.h,(r\d+)\):nomatch', leaf)
    require(len(lookups) == 3 and all(reg + '=#0x0' in leaf for _, reg in lookups) and
            len(re.findall(r'\.h=vasl\(v\d+\.h,r\d+\)', leaf)) >= 2 and '.hf+=' not in leaf,
            'wrong lookup or contraction')
    mul = re.findall(r'(v\d+)\.qf16=vmpy\((v\d+)\.hf,(v\d+)\.hf\)', leaf)
    add, = re.findall(r'(v\d+)\.qf16=vadd\((v\d+)\.qf16,(v\d+)\.hf\)', leaf)
    require(len(mul) == 2 and mul[0][0] == add[1] and mul[0][2] == 'v' + lookups[1][0] and
            add[2] == 'v' + lookups[2][0] and all('.hf=' + v + '.qf16' in leaf for v in (add[0], mul[1][0])),
            'disconnected Qfloat operands')
    build.save(dest / 'codegen.json', dict(header_sha256=build.HEADER_SHA, paths=paths, lookups=lookups, mul=mul, add=add))
    pins = dict(build_id=build.digest(manifest), loaded_host_sha256=expected['host'],
                loaded_skeleton_sha256=expected['skeleton'], disassembly_sha256=build.digest(asm))
    build.save(dest / 'build-pins.json', pins)
    return pins, paths


def controls():
    original = s2.matched()
    rounded = {k: [s2.fbits(s2.half(s2.hbits(s2.single(x)))) for x in v] for k, v in original.items()}
    return dict(requested='ffn', rows=[dict(name=name, requested='ffn', inputs=x) for name, x in
                      (('strict', original), ('converted', rounded))], failures=[], repeats=0)


def records(challenge):
    for kind in ('rows', 'failures'):
        for row in challenge[kind]:
            yield kind, row['name'], row['requested'], row['inputs']
    for repeat in range(challenge['repeats']):
        for arm in s2.ARMS:
            yield 'runs', f'{arm}:{repeat}', arm, challenge['rows'][0]['inputs']


def pack(challenge):
    packet = bytearray(512)
    for kind, _, arm, data in records(challenge):
        gate, up = (data[key + ('' if kind == 'failures' else '32')] for key in ('gate', 'up'))
        n = len(gate)
        span = (n * 4 + 127) & ~127
        at, word = data.get('returned') or (NONE, 0)
        header = [n, IDS[arm], data.get('gate_mod128', 0), data.get('up_mod128', 0),
                  data.get('force_unavailable', 0), data.get('cancel_after') or 0, at, word]
        packet.extend(struct.pack('<8I96x', *header))
        for values in (gate, up):
            packet.extend(struct.pack(f'<{n}I', *values))
            packet.extend(bytes(span - n * 4))
        packet.extend(b'\xa5' * (4 * span + 512))
        if kind == 'rows':
            for name in COLUMNS[IDS[arm]]:
                packet.extend(b'\xa5' * (((n + 63) // 64) * (256 if name.endswith('32') else 128)))
    struct.pack_into('<8I', packet, 0, 0x32534648, 1, len(packet), secrets.randbits(32),
                     len(challenge['rows']), len(challenge['failures']), challenge['repeats'], IDS[challenge['requested']])
    return packet


def invoke(args, prefix, payload, pins):
    request = prefix.with_suffix('.request.bin')
    request.write_bytes(payload)
    opts = ['-oBatchMode=yes', '-oConnectTimeout=10']
    commands = []

    def remote(cmd, **kwargs):
        argv = ['ssh', *opts, args.ssh, cmd]
        commands.append(shlex.join(argv))
        return subprocess.run(argv, capture_output=True, timeout=90, **kwargs)

    tmp = remote('set -eu; test "$(uname -m)" = aarch64; test -r /dev/fastrpc-cdsp; '
                 'mktemp -d /tmp/v75-s2.XXXXXXXX', check=True).stdout.decode().strip()
    require(re.fullmatch(r'/tmp/v75-s2\.[a-zA-Z0-9]{8}', tmp), 'invalid target path')
    try:
        argv = ['scp', *opts, *(str(args.build / name) for name in k1.BINS.values()), f'{args.ssh}:{tmp}/']
        commands.append(shlex.join(argv))
        subprocess.run(argv, check=True, timeout=30)
        host, skel = k1.BINS.values()
        sums = (f"{pins['loaded_host_sha256']}  {host}\n{pins['loaded_skeleton_sha256']}  {skel}\n"
                f"{build.digest(request)}  request.bin")
        check = f"sha256sum --status -c - <<'S2'\n{sums}\nS2\n"
        images = f'sha256sum {host} {skel} request.bin >&2\n'
        cmd = (f'set -eu; cd {tmp}; cat >request.bin; chmod 500 {host}; chmod 400 {skel}\n' + check + images +
               '{ hostname; uname -a; cat /sys/devices/soc0/machine /proc/sys/kernel/random/boot_id; '
               'cat /sys/class/remoteproc/remoteproc2/state /sys/class/remoteproc/remoteproc2/firmware; '
               'sha256sum /lib/firmware/updates/qcom/qcs8300/cdsp0.mbn /lib/aarch64-linux-gnu/libcdsprpc.so.1; } >&2\n'
               f'env -u LD_PRELOAD -u ADSP_LIBRARY_PATH -u HOME_LFM3_MMPROJ -u HOME_LFM3_TOKENIZER DSP_LIBRARY_PATH={tmp} '
               f'HOME_LFM3_BACKBONE={shlex.quote(args.model)} taskset -c 0-3 timeout -k 2s 60s '
               f'strace -qq -f -y -s 0 --seccomp-bpf -o load -e trace=execve,openat,read,pread64,mmap,close '
               f'-P {tmp}/{host} -P {tmp}/{skel} {tmp}/{host} {s2.SELECTOR}\ncat load >&2\n' + images + check)
        run = remote(cmd, input=payload)
        prefix.with_suffix('.jsonl').write_bytes(run.stdout)
        prefix.with_suffix('.load').write_bytes(run.stderr)
        require(not run.returncode, f'{prefix.name} exit={run.returncode}; see {prefix}.load and {prefix}.jsonl')
        log = run.stderr.decode()
        require('cdsp ARCH_VER id=6 rc=0 value=36213' in log and 'cdsp UNSIGNED_PD_SUPPORT id=1 rc=0 value=1' in log and
                re.search(r'cdsp HVX_SUPPORT_128B id=3 rc=0 value=[1-9]\d*', log), 'wrong cDSP')
        require(re.search(r'execve\("' + re.escape(tmp + '/' + host) + r'",.* = 0$', log, re.M) and
                re.search(r'\bread\(\d+<' + re.escape(tmp + '/' + skel) + r'>,.* = [1-9]\d*$', log, re.M),
                'no loader evidence')
        for line in sums.splitlines():
            require(log.splitlines().count(line) == 2, 'changed image or request')
        reply = remote(f'cd {tmp}; cat reply.bin', check=True).stdout
        prefix.with_suffix('.reply.bin').write_bytes(reply)
        return [json.loads(row) for row in run.stdout.splitlines()], reply
    finally:
        remote(f'cd {tmp} && rm -f hmx_session libhome_hmx_probe.so request.bin reply.bin load && rmdir {tmp}', check=True)
        build.save(prefix.with_suffix('.commands.json'), commands)


def session(events, request, reply):
    require(events[0]['data']['mode'] == s2.SELECTOR and events[0]['data']['schema'] == 'v75.s2.raw.v1' and
            events[-1]['event'] == 'end' and events[-1]['data']['events'] == len(events) and
            all(e['index'] == i for i, e in enumerate(events)), 'incomplete session')
    model, = k1.rows(events, 'model')
    same(model['sha256'], k1.device.MODEL, 'model')
    same(k1.rows(events, 'private'), [dict(index=5, bytes=17825792, prot=0)], 'unprotected scratch')
    same(k1.rows(events, 'learned8'), [dict(request_sha256=sha256(request).hexdigest(),
                                          reply_sha256=sha256(reply).hexdigest(), bytes=len(request))], 'wrong readback')
    require(len(request) == len(reply) and request[:128] == reply[:128], 'different challenge')
    calls = k1.rows(events, 'rpc')
    for call, op in zip(calls, (1, 2, 3, 4, 6), strict=True):
        tx, rx = bytes.fromhex(call['request']), bytes.fromhex(call['reply'])
        sizes = [1000 if op == 2 else 112, {1: 128, 2: 104, 3: 936}.get(op, 64)]
        require(call['scalar'] == wire.M17 and not call['rc'] and call['sizes'] == sizes == [len(tx), len(rx)] and
                struct.unpack_from('<II', tx) == (1, op) and struct.unpack_from('<II', tx, 24) == (5, 3) and
                tx[:32] == rx[:32] and struct.unpack_from('<III', rx, 32) == (0, 75, len(tx)), 'wrong method/route')
    execute = calls[2]
    tx, rx = bytes.fromhex(execute['request']), bytes.fromhex(execute['reply'])
    require(tx[8:] == bytes.fromhex(calls[3]['request'])[8:] and tx[32:88] == rx[64:120] and
            struct.unpack_from('<6I', rx, 120) == (0, NONE, 1, 256, 6, 1) and
            struct.unpack_from('<2Q', rx, 144) == (4194816, len(reply)), 'bad ticket or completion')
    registered = [e['index'] for e in events if e['event'] == 'rpc'][1]
    warm = [e for e in events if e['index'] > registered]
    same([(r['index'], r['flags'], r['rc']) for r in k1.rows(warm, 'sync')], [(6, f, 0) for f in (3, 7, 1, 5)], 'warm access')
    require(not k1.rows(warm, 'pack') and [p['name_id'] for p in k1.rows(events, 'pack')] == list(range(1, 73)), 'repack')
    close, = k1.rows(events, 'close')
    require(close['rc'] == close['live_slots'] == 0, 'leaked resources')
    req, sel, default, alt, nonce, width, size, count, start, stop, *mods = struct.unpack_from('<13I', rx, 800)
    require(nonce == struct.unpack_from('<I', request, 12)[0] and size == len(request), 'stale S2 reply')
    _, acquire_rc, owner = struct.unpack_from('<QiI', rx, 368 + wire.STEPS.index('hvx_lock') * 16)
    _, release_rc, release_thread = struct.unpack_from('<QiI', rx, 368 + wire.STEPS.index('hvx_unlock') * 16)
    lock = dict(thread=owner, acquired=start, released=stop, release_thread=release_thread,
                acquire_rc=acquire_rc, release_rc=release_rc, events=[])
    dispatch = dict(requested=SELECTED[req], selected=SELECTED[sel], default=SELECTED[default],
                    default_enabled=default == 5, fallback=SELECTED[alt], board='Ventuno Q', device='cdsp',
                    arch=struct.unpack_from('<I', rx, 36)[0], arch_ver=0x8d75, hvx_bytes=width,
                    scalar=execute['scalar'], sizes=execute['sizes'], activation_rpcs=0, tensor_arg_bytes=0,
                    warm_packed_weight_copy_bytes=0, host_scratch_bytes=0, cpu_tail_lanes=0)
    return dispatch, lock, mods, count


def decode(challenge, events, request, reply, pins, paths):
    dispatch, lock, mods, count = session(events, request, reply)
    require(dispatch['requested'] == dispatch['selected'] == SELECTED[IDS[challenge['requested']]], 'wrong selector')
    tables = {name: reply[i*128:i*128+128].hex() for i, name in enumerate(('index_lut', 'slope', 'bias'), 1)}
    record = dict(schema=s2.CASE['schema'], kind='measured', promoted=False, build=pins, dispatch=dispatch,
                  lookup=dict(table_mod128=mods, rt=0, duplicate_nibbles=True, result='lo', order=list(tables)),
                  tables=tables, paths=paths, lock=lock, rows=[], failures=[], runs=[])
    pos = 512
    for kind, name, arm, inputs in records(challenge):
        require(reply[pos:pos+32] == request[pos:pos+32], 'changed controls ' + name)
        fields = HEADER.unpack_from(reply, pos)
        n, req = fields[:2]
        sel, executed, status, operand, first, phase, published, commits, completed, alt, thread, serial, taps, iteration = fields[8:22]
        lock['events'].append(dict(name=name, thread=thread, serial=serial))
        pos += 128
        span = (4 * n + 127) & ~127
        require(reply[pos:pos+2*span] == request[pos:pos+2*span], 'changed inputs ' + name)
        raw = [memoryview(reply)[pos+i*span:pos+i*span+4*n] for i in range(6)]
        for i, key in enumerate(('gate', 'up')):
            values = inputs[key if kind == 'failures' else key + '32']
            require(raw[i] == raw[i+2] == struct.pack(f'<{n}I', *values), 'wrong restored ' + key + ' ' + name)
        gate, before, gate_after, after = [sha256(x).hexdigest() for x in raw[2:]]
        pos += 6 * span
        guards = sha256(reply[pos:pos+512]).hexdigest()
        pos += 512
        require(guards == s2.GUARD and gate == gate_after and taps == (kind == 'rows') and IDS[arm] == req,
                'wrong guards, taps or route ' + name)
        route = dict(requested=arm, selected=SELECTED[sel], executed=SELECTED[executed], fallback=SELECTED[alt], status=STATUS[status])
        if kind == 'failures':
            require(sel == executed, 'wrong rejection path ' + name)
            del route['executed']
            out = dict(**route, operand=(None, 'gate', 'up', 'product')[operand], first_lane=None if first == NONE else first,
                       rejected_at=PHASE[phase], published_bytes=published, commits=commits, completed=completed,
                       up_before_sha256=before, up_after_sha256=after, gate_after_sha256=gate_after, guard_sha256=guards)
            record[kind].append(dict(name=name, inputs=inputs, outputs=out))
            continue
        require((status, operand, phase, first, completed, published, commits) == (0, 0, 0, NONE, n, 4*n, 1), 'failed ' + name)
        if kind == 'runs':
            record[kind].append(dict(route=route, iteration=iteration, taps=bool(taps), gate_sha256=gate,
                                     up_before_sha256=before, consumed_sha256=after, packed_w_copy_bytes=0,
                                     **dict(zip(TIMES, fields[22:], strict=True))))
            continue
        out = dict(out32=list(struct.unpack(f'<{n}I', raw[5])))
        for column in COLUMNS[req]:
            fmt = 'I' if column.endswith('32') else 'H'
            words = list(struct.unpack_from(f'<{n}{fmt}', reply, pos))
            if column in ('state', 'segment', 'mul_q16', 'add_q16'):
                words = [-1 if word == 0xffff else word for word in words]
            out[column] = words
            pos += ((n + 63) // 64) * 64 * struct.calcsize('<' + fmt)
        io = dict(guard_sha256=guards, gate_after_sha256=gate_after, up_after_sha256=after, input_bytes=[len(x) for x in raw[:2]],
                  published_bytes=published, commits=commits, padded_lanes=(-n) % 64)
        record[kind].append(dict(name=name, route=route, inputs=inputs, outputs=out, io=io))
    require(pos == len(reply) and count == len(lock['events']), 'missing observations')
    s2.check_lock(lock, [name for _, name, _, _ in records(challenge)])
    return record


def capture(args):
    require(re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_@.-]*', args.ssh), 'bad SSH host')
    dest = args.out
    dest.mkdir()
    pins, paths = codegen(args.build, dest)

    def run(name, challenge):
        packet = pack(challenge)
        events, reply = invoke(args, dest / name, packet, pins)
        return decode(challenge, events, packet, reply, pins, paths)

    reference = json.loads((args.primitives / 'primitives.json').read_text())
    s1 = json.loads((args.primitives / 's1-pins.json').read_text())
    s2.s1.validate(reference['s1'], s1, 'measured')
    strict = run('num', controls())
    same(strict['dispatch']['selected'], s2.STRICT, 'candidate in NUM reference')
    for row in strict['rows']:
        same(row['route'], s2.route('ffn'), 'not strict')
        reference[row['name']] = dict(selected=row['route']['selected'], silu32=row['outputs']['silu32'],
                                      gate_sha256=s2.digest(row['inputs']['gate32']), up_sha256=s2.digest(row['inputs']['up32']))
        s2.check_row(row, row['name'], 'ffn', row['inputs'], s2.control('ffn', row['inputs'], {'strict': reference[row['name']]}))
    ref = dest / 'reference.json'
    save(ref, reference)
    external = dict(build=pins, s1=s1, reference_sha256=build.digest(ref))
    build.save(dest / 'pins.json', external)
    s2.reference(ref, external)
    print('pinned reference', external['reference_sha256'], flush=True)
    record = run('candidate', s2.request())
    save(dest / 'trace.json', record)
    print('trace', build.digest(dest / 'trace.json'))
    for run in record['runs']:
        print(run['route']['requested'], run['iteration'], 'restore_us', run['restore_end'] - run['restore_begin'],
              'kernel_us', run['kernel_end'] - run['kernel_begin'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--primitives', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--ssh', default='ventuno')
    parser.add_argument('--model', default='/tmp/lfm3-q8/LFM3-Omni-2B-Q8_0.gguf')
    capture(parser.parse_args())

"""Expand the approved, unmodified S1 probe over S2's distinct ordered operands.

Only S1's input affine slot changes. Take the pre-add product and its explicit
half conversion for product challenges; never feed a candidate result back in.
"""

from bisect import bisect_right
import gzip
import json
from pathlib import Path
import re
import secrets
import shlex
import struct
import subprocess

if __package__:
    from . import capture_v75_s1 as probe, test_v75_s2_learned8 as s2
else:
    import capture_v75_s1 as probe, test_v75_s2_learned8 as s2

build, require = probe.build, probe.require
TX, RX = 125 * 128, 227 * 128

# Run the pinned S1 executable unchanged (including its checks of /proc/self/exe,
# the skeleton and the actual cDSP build ID). Compress *outside* its lifetime.
BATCH = '''
import gzip, subprocess, sys
with gzip.open(sys.stdout.buffer, 'wb', compresslevel=1) as out:
    with gzip.open(sys.stdin.buffer, 'rb') as src:
        while request := src.read(125 * 128):
            with open('request.bin', 'wb') as f:
                f.write(request)
            out.write(subprocess.check_output(['./v75_s1_probe'], timeout=12))
'''


def measure(host, directory, dest, pins, template, keys, kind):
    tx = bytearray(template)
    nonce = secrets.randbits(32)
    requests = bytearray()
    for i in range(0, len(keys), 64):
        lanes = keys[i:i+64]
        block = lanes + [(0,) * len(lanes[0])] * (64 - len(lanes))
        struct.pack_into('<I', tx, 8, (nonce + i) & 0xffffffff)
        for col in range(3):
            struct.pack_into('<64H', tx, (20 + col) * 128, *(k[col] if col < len(k) else 0 for k in block))
        requests.extend(tx)
    packed = gzip.compress(requests, compresslevel=1)
    (dest / f'{kind}.request.gz').write_bytes(packed)
    opts = ['-oBatchMode=yes', '-oConnectTimeout=10']

    def remote(cmd, **kwargs):
        return subprocess.run(['ssh', *opts, host, cmd], capture_output=True, timeout=180, **kwargs)

    tmp = remote('set -e; test "$(uname -m)" = aarch64; test -r /dev/fastrpc-cdsp; '
                 'mktemp -d /tmp/v75-ref.XXXXXXXX', check=True).stdout.decode().strip()
    require(re.fullmatch(r'/tmp/v75-ref\.[a-zA-Z0-9]{8}', tmp), 'bad S1 directory')
    try:
        subprocess.run(['scp', *opts, directory / build.HOST, directory / build.SKEL, f'{host}:{tmp}/'],
                       check=True, timeout=30)
        cmd = (f'set -eu; cd {tmp}; chmod 500 {build.HOST}; chmod 400 {build.SKEL}; '
               f'env -u LD_PRELOAD -u ADSP_LIBRARY_PATH DSP_LIBRARY_PATH={tmp} taskset -c 0-3 '
               f'python3 -c {shlex.quote(BATCH)}')
        run = remote(cmd, input=packed)
        (dest / f'{kind}.reply.gz').write_bytes(run.stdout)
        (dest / f'{kind}.rpc.log').write_bytes(run.stderr)
        require(not run.returncode, f'S1 {kind} failed ({run.returncode}); see {kind}.rpc.log')
    finally:
        remote(f'cd {tmp} && rm -f {build.HOST} {build.SKEL} request.bin && rmdir {tmp}', check=True)
    rx = gzip.decompress(run.stdout)
    count = len(requests) // TX
    require(len(rx) == count * RX, 'missing S1 reply')
    identity = f"build_id={pins['build_id']} loaded_host_sha256={pins['loaded_host_sha256']} loaded_skeleton_sha256={pins['loaded_skeleton_sha256']}"
    for line in (identity, f'scalar=0x12010100 tx={TX} rx={RX} invoke_rc=0 close_rc=0'):
        require(run.stderr.splitlines().count(line.encode()) == count, 'wrong S1 image or dispatch')
    observations = []
    for i in range(count):
        request = memoryview(requests)[i*TX:][:TX]
        reply = memoryview(rx)[i*RX:][:RX]
        require(reply[:12] == request[:12] and reply[64:128] == request[64:128] and reply[RX-TX+128:] == request[128:],
                f'S1 input mismatch {kind}:{i}')
        route, fallback, arch, width, owner, start, stop, lock, unlock, release = struct.unpack_from('<10I', reply, 12)
        thread, serial = struct.unpack_from('<2I', reply, 128 + 7 * 8)
        require((route, fallback, arch, width, lock, unlock) == (probe.SELECTOR, 0, 75, 128, 0, 0) and
                owner == thread == release != 0 and start < serial < stop, f'bad S1 route or lock {kind}:{i}')
        columns = [struct.unpack_from('<64H', reply, (36 + j) * 128) for j in range(4)]
        for lane, key in enumerate(keys[64*i:64*i+64]):
            results = [col[lane] for col in columns]
            observations.append([*key, *(results if kind == 'affine' else results[::2])])
    print(f'S1 {kind}: {count} locked RPCs, {len(keys)} distinct inputs', flush=True)
    return observations


def primitives(host, directory, dest):
    require(re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_@.-]*', host), 'invalid SSH host')
    dest.mkdir()
    pins = json.loads((directory / 'pins.json').read_text())
    for key, name in (('build_id', 'build-inputs.json'), ('loaded_host_sha256', build.HOST),
                      ('loaded_skeleton_sha256', build.SKEL), ('disassembly_sha256', 'linked.asm')):
        require(build.digest(directory / name) == pins[key], 'stale S1 build: ' + name)
    trace = json.loads((directory / 'trace.json').read_text())
    s2.s1.validate(trace, pins, 'measured')
    template = probe.pack(s2.s1.request(), pins['build_id'])
    pairs = s2.s0.PAIRS
    keys = [(a, *pairs[bisect_right(s2.s0.EDGES, s2.half(a)) - 1]) for a in range(0x4800)]
    affine = measure(host, directory, dest, pins, template, keys, 'affine')
    positive = {k[0]: v[-1] for k, v in s2.primitive_table(affine, True).items()}
    products = set()
    for _, arm, panel in s2.panels():
        if arm != s2.SELECTOR:
            continue
        for up, gate in zip(panel['up32'], panel['gate32'], strict=True):
            u, g = (s2.hbits(s2.single(w)) for w in (up, gate))
            a = g & 0x7fff
            y = positive[a] if a < 0x4800 else a
            if s2.half(g) < 0:
                y = s2.hbits(s2.half(y) - s2.half(a))
            products.add((u, y))
    product = measure(host, directory, dest, pins, template, sorted(products), 'product')
    s2.primitive_table(product, False)
    ref = dict(schema=s2.CASE['reference']['schema'], s1=trace, affine=affine, product=product)
    with (dest / 'primitives.json').open('x') as out:
        json.dump(ref, out, separators=(',', ':'), allow_nan=False)
    build.save(dest / 's1-pins.json', pins)
    print('primitives_sha256=' + build.digest(dest / 'primitives.json'))


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--s1', type=Path, required=True)
    parser.add_argument('--ssh', default='ventuno')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    primitives(args.ssh, args.s1, args.out)

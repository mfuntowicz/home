"""Private pipe worker for the connector account. No database or network access."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time


MINUTE = 60_000
WINDOW = 1442 * MINUTE
MAX_BYTES = 262_144
DIRECTORY = Path('/var/lib/home-http-connect')


def require(condition):
    if not condition:
        raise ValueError('Incompatible or unapproved history checkpoint')


def unique_fields(pairs):
    values = dict(pairs)
    require(len(values) == len(pairs))
    return values


def digest(value):
    return (isinstance(value, list) and len(value) == 32
            and all(type(n) is int and 0 <= n <= 255 for n in value))


def validate_rows(rows, now, dns=False):
    require(isinstance(rows, list) and len(rows) <= (1441 if dns else 1443))
    previous = -1
    for row in rows:
        require(isinstance(row, list) and len(row) == 4 and all(type(n) is int for n in row))
        at, a, b, c = row
        require(0 <= at <= now and at // MINUTE > previous)
        previous = at // MINUTE
        if dns:
            require(at % MINUTE == 0 and b >= 0 and c >= 0 and b + c <= a <= 2**53 - 1)
        else:
            require(min(a, b, c) >= 0 and max(a, b, c) <= 10**12)


def stamp(info):
    return [info.st_ino, info.st_mtime_ns]


def load(directory, now):
    # Only a bound, current-format checkpoint is eligible. A checksum detects
    # corruption, not authority. Never fall back to first-install seeding.
    uid = os.geteuid()
    info = directory.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_mode & 0o077 == 0)
    fd = os.open(directory / 'history.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as file:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_mode & 0o077 == 0
                and info.st_nlink == 1 and info.st_size <= MAX_BYTES)
        raw = file.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES)
    stored = json.loads(raw, object_pairs_hook=unique_fields)
    require(set(stored) == {'sha256', 'data'} and digest(stored['sha256']) and isinstance(stored['data'], str))
    require(hashlib.sha256(stored['data'].encode()).digest() == bytes(stored['sha256']))
    state = json.loads(stored['data'], object_pairs_hook=unique_fields)
    require(set(state) == {'publisher', 'audience', 'board', 'epoch', 'meter', 'dns_source', 'dns', 'baseline'})
    require(digest(state['publisher']) and (state['dns_source'] is None or digest(state['dns_source'])))
    validate_rows(state['dns'], now, dns=True)
    baseline = state['baseline']
    if baseline is not None:
        require(set(baseline) == {'generation', 'at', 'queries', 'served', 'blocked'}
                and isinstance(baseline['generation'], str) and type(baseline['at']) is int
                and 0 <= baseline['at'] <= now
                and all(type(baseline[k]) is int and 0 <= baseline[k] < 2**64 for k in ('queries', 'served', 'blocked')))
    return state, stamp(info)


def status(state, version, now):
    audience = state['audience']
    require(isinstance(audience, dict) and set(audience) == {'Granted'} and digest(audience['Granted']))
    require(re.fullmatch('home-projection-v1-[0-9a-f]{32}', state['board'])
            and isinstance(state['epoch'], str) and state['epoch'])
    meter = state['meter']
    require(isinstance(meter, dict) and set(meter) == {'binding', 'rows'})
    binding = meter['binding']
    require(set(binding) == {'instance', 'devices', 'targets'})
    devices, targets = binding['devices'], binding['targets']
    require(isinstance(devices, list) and len(devices) == len(set(devices)) == 2
            and isinstance(targets, list) and len(targets) == len(set(targets)) == 3)
    require(all(re.fullmatch('[0-9a-f]{32}', s) for s in [binding['instance'], *devices, *targets]))
    validate_rows(meter['rows'], now)
    # Do not pass publisher or audience fields to the database reader.
    grant = hashlib.sha256(bytes(state['publisher']) + bytes(audience['Granted'])).hexdigest()
    scope = {'board': state['board'], 'binding': binding, 'epoch': state['epoch'], 'grant': grant}
    return {'scope': scope, 'stamp': version, 'times': [r[0] for r in meter['rows'] if r[0] >= now - WINDOW]}


def inspect(directory, now, *, upgrade=False):
    state, version = load(directory, now)
    if upgrade and (state['meter'] is None or state['audience'] in ('Unbound', 'Withdrawn')):
        return None  # No previously published meter window to guard.
    return status(state, version, now)


def persist(directory, state, version):
    data = json.dumps(state, separators=(',', ':'), allow_nan=False)
    stored = {'sha256': list(hashlib.sha256(data.encode()).digest()), 'data': data}
    raw = json.dumps(stored, separators=(',', ':')).encode()
    require(len(raw) <= MAX_BYTES)
    path = directory / 'history.json'
    parent = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix='.energy-', delete=False) as file:
            temp = Path(file.name)
            try:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
                require(stamp(path.lstat()) == version)
                os.replace(temp, path)
                os.fsync(parent)
            finally:
                temp.unlink(missing_ok=True)
    finally:
        os.close(parent)


def merge(directory, scope, rows, now, *, apply):
    # The recorder can advance while SQLite is being queried. Reopen after
    # stop, compare the complete scope, and give every existing minute priority.
    state, version = load(directory, now)
    current = status(state, version, now)
    require(current['scope'] == scope)
    validate_rows(rows, now)
    merged = {r[0] // MINUTE: r for r in state['meter']['rows'] if r[0] >= now - WINDOW}
    before = len(merged)
    for row in rows:
        if row[0] >= now - WINDOW:
            merged.setdefault(row[0] // MINUTE, row)
    added = len(merged) - before
    if added and apply:
        state['meter']['rows'] = [merged[k] for k in sorted(merged)]
        persist(directory, state, version)
        current = inspect(directory, now)
    return {**current, 'added': added}


if __name__ == '__main__':
    try:
        now_ms = time.time_ns() // 1_000_000
        action = sys.argv[1]
        if action in ('inspect', 'upgrade'):
            result = inspect(DIRECTORY, now_ms, upgrade=action == 'upgrade')
        else:
            require(action in ('preview', 'merge'))
            request = json.load(sys.stdin)
            result = merge(DIRECTORY, request['scope'], request['rows'], now_ms, apply=action == 'merge')
        json.dump(result, sys.stdout)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        sys.exit('Private checkpoint missing, changed, incompatible or not writable')

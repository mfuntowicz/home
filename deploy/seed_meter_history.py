#!/usr/bin/env python3
"""Local-only Shelly backfill. Run as homed, never as the connector."""

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo


MINUTE = 60_000
_DATABASE = Path('/var/lib/home/homed.db')
_REGISTERS = '''
    SELECT d.instance_id, c.endpoint, c.kind, c.id
    FROM capabilities c JOIN devices d ON d.id=c.device_id JOIN instances i ON i.id=d.instance_id
    WHERE i.integration='shelly' AND i.enabled AND d.enabled AND c.enabled
      AND NOT i.tombstoned AND NOT d.tombstoned AND NOT c.tombstoned
'''


@contextmanager
def _snapshot(path):
    # Use one read transaction so that a new poll or a configuration change
    # cannot mix two inventories. Never request config, names or vendor IDs.
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
        deadline = time.monotonic() + 10
        db.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('BEGIN')
        yield db


def _register_keys(targets, grid):
    return [targets.get((f'em1:{grid}', 'energy')), targets.get((f'em1:{1-grid}', 'energy')),
            targets.get((f'em1:{grid}', 'energy_returned'))]


def _polls(db, keys, left, now, start):
    # Validate the latest sequence at each actual poll before choosing a
    # complete triple. In the minute split by the moving edge, prefer the
    # first eligible poll, but still count an earlier one for yesterday.
    return db.execute('''
        WITH readings AS (
            SELECT capability_id, observed_utc_ms AS at, int_value, quality, value_kind,
                   row_number() OVER (PARTITION BY capability_id, observed_utc_ms ORDER BY sequence DESC) AS seq
            FROM samples WHERE capability_id IN (:grid,:solar,:returned)
              AND observed_utc_ms BETWEEN :start_ms AND :end_ms
        ), polls AS (
            SELECT at, max(CASE WHEN capability_id=:grid THEN int_value END) AS imported,
                       max(CASE WHEN capability_id=:solar THEN int_value END) AS solar,
                       max(CASE WHEN capability_id=:returned THEN int_value END) AS exported,
                   row_number() OVER (PARTITION BY at / 60000 ORDER BY at < :left_ms, at) AS first_in_minute
            FROM readings WHERE seq=1 AND quality='confirmed' AND value_kind='integer'
              AND typeof(int_value)='integer' AND int_value BETWEEN 0 AND 1000000000000
            GROUP BY at HAVING count(*)=3
        )
        SELECT at, imported, solar, exported FROM polls WHERE first_in_minute=1 ORDER BY at LIMIT :minutes
    ''', {'grid': keys[0], 'solar': keys[1], 'returned': keys[2], 'left_ms': left,
          'start_ms': start, 'end_ms': now, 'minutes': now // MINUTE - start // MINUTE + 1})


def read_seed(path: Path, grid: int, now: int) -> dict:
    with _snapshot(path) as db:
        fields = db.execute(_REGISTERS + '''
              AND (c.endpoint IN ('em1:0','em1:1') AND c.kind='energy'
                   OR c.endpoint=? AND c.kind='energy_returned')
            LIMIT 4
        ''', (f'em1:{grid}',)).fetchall()
        targets = {(endpoint, kind): target for _, endpoint, kind, target in fields}
        if len(fields) != 3 or len(targets) != 3 or len({row[0] for row in fields}) != 1:
            raise ValueError('Expected one enabled Shelly Pro EM register set')
        keys = _register_keys(targets, grid)
        left = now - 1442 * MINUTE
        rows = _polls(db, keys, left, now, left)
        return {'targets': [key.hex() for key in keys], 'rows': [list(row) for row in rows]}


def _public_id(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{32}', value):
        raise ValueError('Invalid meter ID')
    return bytes.fromhex(value)


def _bound_keys(db, board, binding):
    identity = db.execute('SELECT projection_id FROM projection_identity WHERE id=1').fetchone()
    if not identity or board != 'home-projection-v1-' + identity[0].hex():
        raise ValueError('Projection changed')
    if (not isinstance(binding, dict) or binding.keys() != {'instance', 'devices', 'targets'}
            or not isinstance(binding['devices'], list) or len(binding['devices']) != 2
            or not isinstance(binding['targets'], list) or len(binding['targets']) != 3):
        raise ValueError('Invalid meter binding')
    keys = [_public_id(value) for value in binding['targets']]
    devices = [_public_id(value) for value in binding['devices']]
    # The checkpoint orders devices by role (mains, solar), not channel.
    # Match each register to its own device before accepting either wiring.
    fields = db.execute(_REGISTERS + '''
        AND i.id=? AND d.external_device_id=c.endpoint
        AND ((d.id=? AND c.id IN (?,?)) OR (d.id=? AND c.id=?))
        LIMIT 4
    ''', (_public_id(binding['instance']), devices[0], keys[0], keys[2], devices[1], keys[1]))
    targets = {(endpoint, kind): target for _, endpoint, kind, target in fields}
    if len(targets) != 3 or not any(keys == _register_keys(targets, grid) for grid in (0, 1)):
        raise ValueError('Meter binding changed')
    return keys


def read_recovery(path: Path, board: str, binding: dict, now: int) -> dict:
    local = datetime.fromtimestamp(now // 1000, ZoneInfo('Europe/Paris'))
    midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
    today = int(midnight.timestamp()) * 1000
    yesterday = int((midnight - timedelta(days=1)).timestamp()) * 1000
    left = now - 1442 * MINUTE
    rows = []
    count = 0
    with _snapshot(path) as db:
        keys = _bound_keys(db, board, binding)
        for row in _polls(db, keys, left, now, min(left, yesterday)):
            if yesterday <= row[0] < today:
                count += 1
            if row[0] >= left:
                rows.append(list(row))
    return {'rows': rows, 'yesterday': count}


def _recovery_worker():
    try:
        if sys.argv[1:] != ['--read-recovery']:
            raise ValueError
        data = sys.stdin.buffer.read(4097)
        if len(data) > 4096:
            raise ValueError
        request = json.loads(data)
        if not isinstance(request, dict) or request.keys() != {'board', 'binding'}:
            raise ValueError
        result = read_recovery(_DATABASE, request['board'], request['binding'], time.time_ns() // 1_000_000)
        print(json.dumps(result, separators=(',', ':')), flush=True)
    except (OSError, sqlite3.Error, ValueError, KeyError, RecursionError):
        raise SystemExit('Cannot read meter history') from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--grid-channel', type=int, choices=[0, 1], required=True)
    parser.add_argument('--database', type=Path, default=_DATABASE)
    parser.add_argument('--output', type=Path, required=True, help='New owner-only staging file')
    args = parser.parse_args()
    try:
        seed = read_seed(args.database, args.grid_channel, time.time_ns() // 1_000_000)
        if not seed['rows']:
            parser.error('No synchronized confirmed meter polls in the last day')
        data = json.dumps(seed, separators=(',', ':')).encode('ascii')
        fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, 'wb') as out:
                out.write(data)
        except OSError:
            args.output.unlink(missing_ok=True)
            raise
    except (OSError, sqlite3.Error, ValueError):
        parser.error('Cannot prepare meter history; check the binding, database and staging file')


if __name__ == '__main__':
    if '--read-recovery' in sys.argv[1:]:
        _recovery_worker()
    else:
        main()

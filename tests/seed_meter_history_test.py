"""Offline migration cases for the owner-only Space meter backfill."""

import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'deploy'))
from seed_meter_history import read_recovery, read_seed


NOW = 1_800_000_000_000
MINUTE = 60_000
HOUR = 60 * MINUTE
PARIS = ZoneInfo('Europe/Paris')


def target(n):
    return n.to_bytes(16, 'big')


class MeterDatabase(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / 'homed.db'
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript('''
            PRAGMA journal_mode=WAL;
            CREATE TABLE instances(id, integration, enabled DEFAULT 1, tombstoned DEFAULT 0);
            CREATE TABLE devices(id, instance_id, external_device_id, enabled DEFAULT 1, tombstoned DEFAULT 0);
            CREATE TABLE capabilities(id, device_id, endpoint, kind, enabled DEFAULT 1, tombstoned DEFAULT 0);
            CREATE TABLE samples(capability_id, observed_utc_ms, sequence, int_value, quality, value_kind DEFAULT 'integer',
                                 PRIMARY KEY (capability_id, observed_utc_ms, sequence));
        ''')
        self.registers = []

    def add_meter(self, instance, devices):
        self.db.execute("INSERT INTO instances(id, integration) VALUES (?, 'shelly')", (instance,))
        for channel, device in enumerate(devices):
            endpoint = f'em1:{channel}'
            self.db.execute('INSERT INTO devices(id,instance_id,external_device_id) VALUES (?,?,?)',
                            (device, instance, endpoint))
            for kind in ('energy', 'energy_returned', 'power_flow'):
                register = target(len(self.registers) + 1)
                self.registers.append(register)
                self.db.execute('INSERT INTO capabilities(id,device_id,endpoint,kind) VALUES (?,?,?,?)',
                                (register, device, endpoint, kind))

    def poll(self, at, base, quality='confirmed', seq=1, omit=None):
        self.db.executemany('INSERT INTO samples(capability_id,observed_utc_ms,sequence,int_value,quality) VALUES (?,?,?,?,?)',
                            [(cap, at, seq, base+n, quality) for n, cap in enumerate(self.registers, 1) if cap != omit])


class MeterSeedTest(MeterDatabase):
    def setUp(self):
        super().setUp()
        self.add_meter(10, (1, 2))
        self.db.executescript('''
            INSERT INTO instances(id, integration) VALUES (20, 'shelly');
            INSERT INTO devices(id,instance_id) VALUES (3,20);
        ''')
        self.db.commit()

    def test_only_confirmed_simultaneous_registers_with_selected_wiring(self):
        start = NOW - 2*MINUTE
        self.poll(start, 100)
        self.poll(start, 120, seq=2)
        self.poll(start + 3000, 130)
        self.poll(start + MINUTE, 150)
        self.db.execute('UPDATE samples SET observed_utc_ms=observed_utc_ms-1 WHERE capability_id=? AND observed_utc_ms=?',
                        (target(4), start + MINUTE))
        self.poll(start + MINUTE + 2000, 200, 'stale')
        self.poll(NOW, 300)
        self.poll(NOW + MINUTE, 400)
        self.db.commit()
        self.assertEqual(read_seed(self.path, 0, NOW), {
            'targets': [target(n).hex() for n in (1, 4, 2)],
            'rows': [[start, 121, 124, 122], [NOW, 301, 304, 302]],
        })
        self.assertEqual(read_seed(self.path, 1, NOW)['rows'], [[start, 124, 121, 125], [NOW, 304, 301, 305]])

    def test_bounded_day_and_left_edge_even_with_older_data(self):
        for minute in range(1500):
            self.poll(NOW - minute*MINUTE, 3000-minute)
        self.db.commit()
        rows = read_seed(self.path, 0, NOW)['rows']
        self.assertEqual([row[0] for row in rows], list(range(NOW-1442*MINUTE, NOW+1, MINUTE)))

    def test_foreign_mixed_or_disabled_bindings_fail_closed(self):
        self.poll(NOW, 10)
        self.db.execute('UPDATE devices SET instance_id=20 WHERE id=2')
        self.db.commit()
        with self.assertRaises(ValueError):
            read_seed(self.path, 0, NOW)
        self.db.execute('UPDATE devices SET instance_id=10, tombstoned=1 WHERE id=2')
        self.db.commit()
        with self.assertRaises(ValueError):
            read_seed(self.path, 0, NOW)
        self.assertFalse((self.path.parent / 'absent.db').exists())
        with self.assertRaises(sqlite3.OperationalError):
            read_seed(self.path.parent / 'absent.db', 0, NOW)
        self.assertFalse((self.path.parent / 'absent.db').exists())


class MeterRecoveryTest(MeterDatabase):
    PROJECTION = bytes.fromhex('00112233445566778899aabbccddeeff')
    BOARD = 'home-projection-v1-' + PROJECTION.hex()
    INSTANCE, OTHER_INSTANCE = target(10), target(20)
    DEVICES = (target(101), target(102))
    FOREIGN_DEVICES = (target(201), target(202))

    def setUp(self):
        super().setUp()
        self.db.executescript('''
            CREATE TABLE projection_identity (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                policy BLOB NOT NULL CHECK(length(policy) = 32),
                projection_id BLOB NOT NULL CHECK(length(projection_id) = 16)
            ) STRICT;
        ''')
        self.db.execute('INSERT INTO projection_identity VALUES (1, ?, ?)',
                        (b'p' * 32, self.PROJECTION))
        self.add_meter(self.INSTANCE, self.DEVICES)
        self.add_meter(self.OTHER_INSTANCE, self.FOREIGN_DEVICES)
        self.db.commit()

    def binding(self, grid):
        return {
            'instance': self.INSTANCE.hex(),
            'devices': [self.DEVICES[grid].hex(), self.DEVICES[1-grid].hex()],
            'targets': [target(n).hex() for n in ((1, 4, 2) if grid == 0 else (4, 1, 5))],
        }

    def recover(self, grid=0, *, board=None, binding=None, now=NOW, path=None):
        self.db.commit()
        return read_recovery(
            self.path if path is None else path,
            self.BOARD if board is None else board,
            self.binding(grid) if binding is None else binding,
            now,
        )

    @staticmethod
    def paris_ms(year, month, day, hour=0):
        return int(datetime(year, month, day, hour, tzinfo=PARIS).timestamp()) * 1000

    def test_recovers_both_grid_directions_without_unrelated_samples(self):
        start = NOW - 2 * MINUTE
        self.poll(start, 100)
        self.poll(NOW, 300)
        self.assertEqual(self.recover(0), {
            'rows': [[start, 101, 104, 102], [NOW, 301, 304, 302]],
            'yesterday': 0,
        })
        self.assertEqual(self.recover(1), {
            'rows': [[start, 104, 101, 105], [NOW, 304, 301, 305]],
            'yesterday': 0,
        })
        # Rust serializes devices in mains/solar order, not physical channel order.
        with self.assertRaises(ValueError):
            self.recover(binding={**self.binding(1), 'devices': self.binding(0)['devices']})

    def test_rows_window_and_yesterday_have_independent_bounds(self):
        yesterday = self.paris_ms(2027, 1, 14)
        now = self.paris_ms(2027, 1, 15, hour=9) + 30_000
        left = now - 1442 * MINUTE
        self.poll(yesterday, 10)
        self.poll(now - 1443 * MINUTE, 20)
        self.poll(left - 1, 25)
        self.poll(left, 30)
        self.poll(now - 2 * MINUTE, 40)
        self.poll(now, 50)
        self.poll(now + MINUTE, 60)
        self.assertEqual(self.recover(now=now), {
            'rows': [
                [left, 31, 34, 32],
                [now - 2 * MINUTE, 41, 44, 42],
                [now, 51, 54, 52],
            ],
            'yesterday': 3,
        })

    def test_incomplete_overlapping_polls_use_latest_sequence_and_earliest_minute(self):
        t0 = NOW - 10 * MINUTE
        self.poll(t0, 10, seq=1)
        self.poll(t0, 20, seq=2)
        t1 = NOW - 9 * MINUTE
        self.poll(t1, 30, seq=1)
        self.db.execute("INSERT INTO samples VALUES (?, ?, 2, 999, 'stale', 'integer')", (target(1), t1))
        t2 = NOW - 8 * MINUTE
        self.poll(t2, 40, omit=target(2))
        t3 = NOW - 7 * MINUTE
        self.poll(t3, 50)
        self.poll(t3 + 3000, 60)
        t4 = NOW - 6 * MINUTE
        self.poll(t4, 60, omit=target(1))
        self.poll(t4 + 2000, 70)
        t5 = NOW - 5 * MINUTE
        self.poll(t5, 80, omit=target(2))
        self.db.execute("INSERT INTO samples VALUES (?, ?, 1, 82, 'confirmed', 'integer')", (target(2), t5 + 1))
        self.assertEqual(self.recover(), {
            'rows': [
                [t0, 21, 24, 22],
                [t3, 51, 54, 52],
                [t4 + 2000, 71, 74, 72],
            ],
            'yesterday': 0,
        })

    def test_yesterday_counts_paris_dst_days_and_complete_minutes(self):
        for yesterday_date, today_date, hours, expected_count in (
                ((2026, 3, 29), (2026, 3, 30), 23, 4),
                ((2026, 10, 25), (2026, 10, 26), 25, 5)):
            with self.subTest(yesterday=yesterday_date):
                self.db.execute('DELETE FROM samples')
                start = self.paris_ms(*yesterday_date)
                end = self.paris_ms(*today_date)
                now = self.paris_ms(*today_date, hour=12)
                self.assertEqual((end - start) // HOUR, hours)
                self.poll(start + 3 * HOUR, 40, omit=target(2))
                self.poll(start + 4 * HOUR, 50, quality='stale')
                schedule = [(start - MINUTE, 10), (start, 20), (start + 2000, 30),
                            (start + 5 * HOUR, 60), (start + 12 * HOUR, 70),
                            (start + 24 * HOUR, 80), (end - MINUTE, 90), (end, 100)]
                for at, base in schedule:
                    self.poll(at, base)
                expected_rows = [[at, base + 1, base + 4, base + 2]
                                 for at, base in sorted(schedule) if at >= now - 1442 * MINUTE]
                result = self.recover(now=now)
                self.assertEqual(result['rows'], expected_rows)
                self.assertEqual(result['yesterday'], expected_count)

    def test_disabled_tombstoned_and_moved_binding_entities_fail_closed(self):
        self.poll(NOW, 100)
        self.assertEqual(self.recover()['rows'], [[NOW, 101, 104, 102]])
        original = sqlite3.connect(':memory:')
        self.addCleanup(original.close)
        self.db.backup(original)
        for change, *params in (
                ('instances SET enabled=0', self.INSTANCE),
                ('instances SET tombstoned=1', self.INSTANCE),
                ("instances SET integration='hue'", self.INSTANCE),
                ('devices SET enabled=0', self.DEVICES[0]),
                ('devices SET tombstoned=1', self.DEVICES[1]),
                ('devices SET instance_id=?', self.OTHER_INSTANCE, self.DEVICES[1]),
                ("devices SET external_device_id='em1:1'", self.DEVICES[0]),
                ('capabilities SET enabled=0', target(1)),
                ('capabilities SET tombstoned=1', target(2)),
                ("capabilities SET endpoint='em1:1'", target(2))):
            with self.subTest(change=change):
                original.backup(self.db)
                self.db.execute(f'UPDATE {change} WHERE id=?', params)
                with self.assertRaises(ValueError):
                    self.recover()

    def test_wrong_projection_and_mismatched_bindings_fail_closed(self):
        self.poll(NOW, 100)
        for name, board in (
                ('foreign projection', 'home-projection-v1-' + 'ff' * 16),
                ('uppercase projection', 'home-projection-v1-' + self.PROJECTION.hex().upper()),
                ('wrong prefix', 'home-board-1')):
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    self.recover(board=board)
        binding = self.binding(0)
        a, b = binding['devices']
        x, y = (device.hex() for device in self.FOREIGN_DEVICES)
        grid, solar, returned = binding['targets']
        for field, value in (
                ('instance', self.OTHER_INSTANCE.hex()),
                ('instance', self.INSTANCE.hex().upper()),
                ('devices', [x, b]), ('devices', [b, a]), ('devices', [a, y]), ('devices', [a]),
                ('targets', [grid, solar, target(5).hex()]),
                ('targets', [solar, solar, returned]),
                ('targets', [target(7).hex(), solar, returned]),
                ('targets', [grid, solar, target(3).hex()]),
                ('targets', [grid, '00' * 16, returned]),
                ('targets', [grid, solar])):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                self.recover(binding={**binding, field: value})
        self.db.execute('DELETE FROM projection_identity')
        with self.assertRaises(ValueError):
            self.recover()
        absent = self.path.parent / 'absent.db'
        with self.assertRaises(sqlite3.OperationalError):
            self.recover(path=absent)
        self.assertFalse(absent.exists())


if __name__ == '__main__':
    unittest.main()

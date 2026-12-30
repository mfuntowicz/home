"""Owner-only repair of an already authorized connector, using private fixtures."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'deploy'))
import board
import recover_energy as recovery

MINUTE = 60_000
NOW = 1_800_000_000_000


class RecoverEnergyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.path = self.directory / 'history.json'
        self.live = [NOW - MINUTE, 6, 8, 3]
        self.first = [NOW - 1400 * MINUTE, 1, 2, 0]
        self.saved = {
            'publisher': [1] * 32, 'audience': {'Granted': [2] * 32},
            'board': 'home-projection-v1-' + '01' * 16, 'epoch': 'boot-a',
            'meter': {'binding': {'instance': '11' * 16, 'devices': ['22' * 16, '33' * 16],
                                  'targets': ['44' * 16, '55' * 16, '66' * 16]}, 'rows': [self.live]},
            'dns_source': [3] * 32, 'dns': [[NOW, 15, 7, 3]],
            'baseline': {'generation': 'ab' * 16, 'at': NOW, 'queries': 111, 'served': 88, 'blocked': 12},
        }
        self.store()
        self.scope = recovery.inspect(self.directory, NOW)['scope']

    def store(self):
        data = json.dumps(self.saved, separators=(',', ':'))
        self.path.write_text(json.dumps({'sha256': list(hashlib.sha256(data.encode()).digest()), 'data': data}))
        self.path.chmod(0o600)

    def merge(self, rows, apply=True):
        return recovery.merge(self.directory, self.scope, rows, NOW, apply=apply)

    def test_fill_only_missing_minutes_preserving_the_latest_checkpoint(self):
        # The live recorder wrote during the read-only SQLite query.
        self.saved['meter']['rows'].append([NOW, 8, 12, 4])
        self.saved['dns'][0][1] += 1
        self.store()
        original = self.path.read_bytes()
        incoming = [self.first, [NOW - MINUTE + 2000, 7, 9, 3], [NOW, 99, 99, 99]]
        self.assertEqual(self.merge(incoming, apply=False)['added'], 1)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(self.merge(incoming)['added'], 1)
        repaired = json.loads(self.path.read_bytes())
        self.assertEqual(bytes(repaired['sha256']), hashlib.sha256(repaired['data'].encode()).digest())
        self.saved['meter']['rows'].insert(0, self.first)
        self.assertEqual(json.loads(repaired['data']), self.saved)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        inode = self.path.stat().st_ino
        self.assertEqual(self.merge(incoming)['added'], 0)
        self.assertEqual(self.path.stat().st_ino, inode)

    def test_no_reenrollment_or_cross_scope_replay(self):
        for field, value in [('publisher', [4] * 32), ('audience', {'Granted': [5] * 32}),
                             ('board', 'home-projection-v1-' + 'ef' * 16), ('epoch', 'boot-b'),
                             ('meter', None), ('audience', 'Withdrawn'), ('audience', 'Unbound'),
                             ('board', 'home-board-1'), ('unexpected', 42)]:
            with self.subTest(field=field), patch.dict(self.saved, {field: value}):
                self.store()
                before = self.path.read_bytes()
                with self.assertRaises(ValueError):
                    self.merge([self.first])
                self.assertEqual(self.path.read_bytes(), before)
        self.saved['meter']['binding']['devices'].reverse()
        self.store()
        with self.assertRaises(ValueError):
            self.merge([self.first])

    def test_invalid_or_insecure_input_never_replaces_anything(self):
        before = self.path.read_bytes()
        for rows in [[self.first, self.first], [[NOW + 1, 0, 0, 0]], [[NOW - MINUTE, -1, 0, 0]],
                     [[NOW - MINUTE, 0, True, 0]], [[NOW - MINUTE, 0, 0, 10**12 + 1]]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.merge(rows)
        self.assertEqual(self.path.read_bytes(), before)
        self.directory.chmod(0o750)
        with self.assertRaises((ValueError, PermissionError)):
            self.merge([self.first])
        self.directory.chmod(0o700)
        other = self.directory / 'target'
        self.path.rename(other)
        self.path.symlink_to(other)
        with self.assertRaises((OSError, ValueError)):
            self.merge([self.first])
        self.assertEqual(other.read_bytes(), before)
        self.path.unlink()
        self.path.write_bytes(before.replace(b'boot-a', b'boot-b'))
        self.path.chmod(0o600)
        with self.assertRaises(ValueError):
            self.merge([self.first])
        self.path.unlink()
        with self.assertRaises((FileNotFoundError, ValueError)):
            self.merge([self.first])
        self.assertFalse(self.path.exists())

    def test_failed_install_keeps_original_and_cleans_private_temporary(self):
        original = self.path.read_bytes()
        with patch('os.replace', side_effect=OSError('full')), self.assertRaises(OSError):
            self.merge([self.first])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.directory.iterdir()), [self.path])

    def test_private_pipe_recovery_preserves_live_rows_and_redacts_a_changed_grant(self):
        # Launch both real -I workers as the test user against disposable
        # SQLite and connector state. No systemd, privileges or actual meter.
        sys.path.insert(0, str(Path(__file__).parent))
        self.addCleanup(sys.path.pop, 0)
        from seed_meter_history_test import MeterRecoveryTest
        meter = MeterRecoveryTest()
        meter.setUp()
        self.addCleanup(meter.doCleanups)
        meter.poll(self.first[0], 903001)
        meter.poll(self.live[0], 903002)
        meter.db.commit()
        self.saved['board'] = meter.BOARD
        self.saved['meter']['binding'] = meter.binding(1)
        self.store()
        os.utime(self.path, ns=(NOW * 10**6, NOW * 10**6))
        scripts = Path(board.__file__).parent
        clock = f'import time; time.time_ns = lambda: {NOW * 10**6}\n'
        workers = {
            board.CONNECTOR: clock + (scripts / 'recover_energy.py').read_text().replace(
                str(recovery.DIRECTORY), str(self.directory)),
            'homed': clock + (scripts / 'seed_meter_history.py').read_text().replace(str(board.DB), str(meter.path)),
        }
        run = subprocess.run
        def dispatch(command, **kwargs):
            for key in ('user', 'group', 'extra_groups'):
                del kwargs[key]
            return run(command, **kwargs)

        def switch(operation):
            if operation == 'start':
                # The resumed recorder rewrites the latest checkpoint.
                self.saved, _ = recovery.load(self.directory, NOW)
                self.store()
                os.utime(self.path, ns=(NOW * 10**6, NOW * 10**6))

        output = io.StringIO()
        with patch.dict(board.WORKERS, workers), patch.object(subprocess, 'run', dispatch), \
                patch.object(board.time, 'time_ns', return_value=NOW * 10**6), \
                patch.object(board, 'active', return_value=True), \
                patch.object(board, 'set_connector', side_effect=switch), \
                patch.object(subprocess, 'check_output', side_effect=lambda command, **kwargs:
                             'inactive\n' if 'ActiveState' in command else
                             'User=home-http-connect\nStateDirectory=home-http-connect\n'), \
                contextlib.redirect_stdout(output):
            original = self.path.read_bytes()
            board.recover_energy(preview=True)
            self.assertEqual(self.path.read_bytes(), original)
            board.recover_energy(preview=False)
            self.assertEqual(self.saved['meter']['rows'], [[self.first[0], 903005, 903002, 903006], self.live])
            self.assertEqual(self.saved['dns'], [[NOW, 15, 7, 3]])
            scope = board.meter_status()['scope']
            self.saved['audience'] = 'Withdrawn'
            self.store()
            before = self.path.read_bytes()
            with self.assertRaises(RuntimeError) as denied:
                board.merge_meter(scope, [self.first], apply=True)
            self.assertEqual(self.path.read_bytes(), before)
        self.assertIn('Added 1 missing', output.getvalue())
        for private in [meter.BOARD, '903005', scope['grant']]:
            self.assertNotIn(private, output.getvalue() + str(denied.exception))

    def test_upgrade_allows_rolloff_and_reboot_but_detects_missing_day(self):
        self.saved['meter']['rows'].insert(0, self.first)
        self.store()
        before = recovery.inspect(self.directory, NOW)
        self.saved['epoch'] = 'another-boot'
        self.saved['meter']['rows'] = [self.live, [NOW, 8, 12, 4]]
        self.store()
        after = recovery.inspect(self.directory, NOW)
        with self.assertRaises(RuntimeError):
            board.verify_meter_retention(before, after, NOW)
        board.verify_meter_retention(before, after, NOW + 45 * MINUTE)
        self.saved['audience'] = {'Granted': [8] * 32}
        self.store()
        with self.assertRaises(RuntimeError):
            board.verify_meter_retention(before, recovery.inspect(self.directory, NOW), NOW + 45 * MINUTE)


if __name__ == '__main__':
    unittest.main()

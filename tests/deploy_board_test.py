#!/usr/bin/env python3
"""Exercise the update path without SSH, sudo, systemd or real controller data."""

import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def deploy(*goals, **options):
    return subprocess.run(
        ['make', '--no-print-directory', 'deploy', *goals, 'DRY_RUN=1', *[f'{k}={v}' for k, v in options.items()]],
        cwd=ROOT, text=True, capture_output=True, timeout=5,
    )


class Commands(unittest.TestCase):
    def test_select_one_component(self):
        for component, binaries in [('board', 'homed home-http'), ('homed', 'homed'),
                                    ('home-http', 'home-http'), ('dnsd', 'dnsd')]:
            with self.subTest(component=component):
                result = deploy(component)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f'Binaries: {binaries}\n', result.stdout)

    def test_reject_ambiguous_or_unsafe_selections_before_build(self):
        for goals in [(), ('unknown',), ('board', 'space'), ('space', 'dnsd')]:
            result = deploy(*goals)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('make deploy', result.stderr)
        for opts in [dict(DEPLOY_HOST='-oProxyCommand=bad'), dict(STAGED='../wrong'), dict(STAGE_ONLY='maybe')]:
            self.assertNotEqual(deploy('board', **opts).returncode, 0)


class Activation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('board', ROOT / 'deploy/board.py')
        cls.board = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.board)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.live = self.root / 'bin'
        self.stage = self.root / 'upload'
        self.live.mkdir()
        self.stage.mkdir()
        self.db = self.root / 'homed.db'
        self.enterContext(patch.object(self.board, 'HISTORY', self.root / 'history.json'))
        with sqlite3.connect(self.db) as db:
            db.executescript('CREATE TABLE schema_migrations(version INTEGER); INSERT INTO schema_migrations VALUES(4);')
        db.close()
        for name in ['homed', 'omni-infer', 'home-http', 'dnsd']:
            (self.live / name).write_bytes(b'old ' + name.encode())
            (self.stage / name).write_bytes(b'new ' + name.encode())
        self.active = {'homed', 'home-http-local', 'home-http-connect', 'home-http-transport', 'homed-assistant', 'dnsd'}
        self.restarts = []
        self.http = {role: '/opt/home/bin/home-http' for role in ('local', 'transport', 'connect')}
        self.enterContext(patch.object(subprocess, 'check_output', side_effect=self.exec_start))
        self.verify_agent = self.enterContext(patch.object(self.board, 'verify_agent'))
        for name, action in [('active', self.active.__contains__), ('restart', self.restarts.append),
                             ('verify_running', lambda units: None), ('validate_dns', lambda binary: None)]:
            mock = patch.object(self.board, name, side_effect=action)
            setattr(self, name + '_mock', mock.start())
            self.addCleanup(mock.stop)

    def exec_start(self, command, **kwargs):
        if 'User,StateDirectory' in command:
            return 'User=home-http-connect\nStateDirectory=home-http-connect\n'
        if 'ActiveState' in command:
            return 'inactive\n'
        role = command[-1].removeprefix('home-http-').removesuffix('.service')
        path = self.http[role]
        return f'{{ path={path} ; argv[]={path} {role} ; ignore_errors=no ; pid=42 ; }}\n'

    def connector_copy(self):
        copy = self.live / 'home-http-history'
        copy.write_bytes((self.live / 'home-http').read_bytes())
        self.http['connect'] = '/opt/home/bin/home-http-history'
        return copy

    def release(self, component='board'):
        names = self.board.COMPONENTS[component]
        if 'homed' in names and (self.live / 'omni-infer').exists():
            names = (*names, 'omni-infer')
        manifest = self.board.manifest(component, self.stage, {name: self.board.sha(self.live / name) for name in names})
        (self.stage / 'manifest.json').write_bytes(manifest)
        return hashlib.sha256(manifest).hexdigest()

    def install(self, digest, component='board'):
        self.board.install(component, digest, self.stage, self.root, self.db)

    def test_owner_recovery_preview_empty_and_denials_do_not_interrupt_service(self):
        approval = {'board': 'scope', 'binding': {'targets': ['a', 'b', 'c']}}
        data = {'rows': [[100, 1, 2, 3]], 'yesterday': 1}
        with patch.object(self.board, 'meter_status', return_value={'scope': approval}), \
                patch.object(self.board, 'read_meter', return_value=data) as reader, \
                patch.object(self.board, 'merge_meter', return_value={'added': 1}) as merge, \
                patch.object(self.board, 'set_connector') as switch:
            self.board.recover_energy(preview=True)
            self.assertFalse(switch.called)
            merge.return_value = {'added': 0}
            self.board.recover_energy(preview=False)
            self.assertFalse(switch.called)
            reader.side_effect = ValueError('scope changed')
            with self.assertRaises(ValueError):
                self.board.recover_energy(preview=False)
            self.assertFalse(switch.called)

    def test_owner_recovery_reports_absent_history_without_a_restart(self):
        with patch.object(self.board, 'meter_status', return_value={'scope': {}}), \
                patch.object(self.board, 'read_meter', return_value={'rows': [], 'yesterday': 0}), \
                patch.object(self.board, 'set_connector') as switch, \
                self.assertRaisesRegex(RuntimeError, 'No confirmed'):
            self.board.recover_energy(preview=False)
        self.assertFalse(switch.called)

    def test_owner_recovery_cannot_write_while_the_connector_is_active(self):
        with patch.object(self.board, 'meter_status', return_value={'scope': {}}), \
                patch.object(self.board, 'read_meter', return_value={'rows': [[100, 1, 2, 3]], 'yesterday': 1}), \
                patch.object(self.board, 'merge_meter', return_value={'added': 1}) as merge, \
                patch.object(self.board, 'set_connector'), \
                patch.object(subprocess, 'check_output', return_value='active\n'), \
                self.assertRaisesRegex(RuntimeError, 'not stopped'):
            self.board.recover_energy(preview=False)
        self.assertEqual(merge.call_count, 1)

    def test_upgrade_waits_for_a_write_after_activation_not_during_staging(self):
        scope = {'board': 'unchanged', 'binding': {}, 'grant': 'same', 'epoch': 'a'}
        now = 1_800_000_000_000
        before = {'scope': scope, 'stamp': [1, (now - 1000) * 10**6], 'times': [now - 90_000]}
        # An old process saves a complete window during the install. Only the
        # next write, after startup, reveals the new process dropped a minute.
        staged = {**before, 'stamp': [2, (now - 1) * 10**6]}
        fresh = {'scope': {**scope, 'epoch': 'b'}, 'stamp': [3, now * 10**6], 'times': [now]}
        with patch.object(self.board, 'upgrade_meter_status', return_value=before), \
                patch.object(self.board, 'worker', side_effect=[staged, fresh]), \
                patch.object(self.board.time, 'time_ns', return_value=now * 10**6), \
                patch.object(self.board.time, 'sleep'), \
                self.assertRaisesRegex(RuntimeError, 'not retained'):
            self.install(self.release())
        self.assertEqual(len(self.restarts), 1)
        self.assertEqual((self.live / 'home-http').read_bytes(), b'new home-http')

    def test_owner_recovery_always_resumes_the_connector_after_a_failed_merge(self):
        operations = []
        with patch.object(self.board, 'meter_status', return_value={'scope': {}}), \
                patch.object(self.board, 'read_meter', return_value={'rows': [[100, 1, 2, 3]], 'yesterday': 1}), \
                patch.object(self.board, 'merge_meter', side_effect=[{'added': 1}, OSError('disk full')]), \
                patch.object(self.board, 'set_connector', side_effect=operations.append):
            with self.assertRaises(OSError):
                self.board.recover_energy(preview=False)
        self.assertEqual(operations, ['stop', 'start'])

    def test_upgrade_refuses_an_incompatible_checkpoint_before_it_can_be_overwritten(self):
        digest = self.release()
        with patch.object(self.board, 'upgrade_meter_status', side_effect=ValueError('unsupported history')):
            with self.assertRaisesRegex(ValueError, 'unsupported history'):
                self.install(digest)
        self.assertFalse(self.restarts)
        self.assertEqual((self.live / 'homed').read_bytes(), b'old homed')
        self.assertEqual((self.live / 'home-http').read_bytes(), b'old home-http')

    def test_upload_verification_checks_all_files_with_the_target_checksum_tool(self):
        run = subprocess.run
        programs = ('homed', 'home-http', 'omni-infer')
        previous = ''.join(f'{self.board.sha(self.live / name)}  {name}\n' for name in programs)

        def transfer(command, **kwargs):
            if command[0] == 'bash':
                for name in programs:
                    (Path(command[-1]) / name).write_bytes((self.stage / name).read_bytes())
            elif command[0] == 'scp':
                for source in command[-len(programs) - 2:-1]:
                    (self.stage / source.name).write_bytes(source.read_bytes())
            elif 'input' in kwargs:
                return run(['sha256sum', '--status', '-c', '-'], cwd=self.stage, **kwargs)

        with patch.object(subprocess, 'check_output', return_value=previous), patch.object(subprocess, 'run', transfer):
            digest = self.board.stage_release('board', 'fixture')
        self.assertEqual(self.board.sha(self.stage / 'manifest.json'), digest)
        release = json.loads((self.stage / 'manifest.json').read_bytes())
        self.assertEqual(release['files']['omni-infer'], self.board.sha(self.stage / 'omni-infer'))

    def test_atomic_upgrade_preserves_dns_and_backs_up_before_migration(self):
        self.install(self.release())
        self.assertEqual((self.live / 'homed').read_bytes(), b'new homed')
        self.assertEqual((self.live / 'omni-infer').read_bytes(), b'new omni-infer')
        self.assertEqual((self.live / 'home-http').read_bytes(), b'new home-http')
        self.assertEqual((self.live / 'dnsd').read_bytes(), b'old dnsd')
        self.assertEqual(set(self.restarts[0]), {'homed', 'home-http-local', 'home-http-connect', 'home-http-transport'})
        self.assertEqual(len(self.restarts), 1)
        previous, = self.root.glob('.previous-*/homed.db')
        self.assertEqual(previous.parent.stat().st_mode & 0o777, 0o700)
        with sqlite3.connect(previous) as backup:
            self.assertEqual(backup.execute('SELECT max(version) FROM schema_migrations').fetchone(), (4,))
        backup.close()
        self.assertEqual((previous.parent / 'homed').read_bytes(), b'old homed')
        self.assertEqual((previous.parent / 'omni-infer').read_bytes(), b'old omni-infer')

    def test_connector_drop_in_gets_the_release_but_unused_copies_stay_untouched(self):
        connector = self.connector_copy()
        unused = self.live / 'home-http-weather'
        unused.write_bytes(b'older release')
        self.install(self.release())
        self.assertEqual(connector.read_bytes(), b'new home-http')
        self.assertEqual(unused.read_bytes(), b'older release')
        previous, = self.root.glob('.previous-*/home-http-history')
        self.assertEqual(previous.read_bytes(), b'old home-http')

    def test_unsafe_or_diverged_drop_in_rejects_the_whole_release(self):
        digest = self.release()
        connector = self.connector_copy()
        connector.write_bytes(b'unrelated custom binary')
        for path in ['/opt/home/bin/home-http-history', '/opt/home/bin/other', '/tmp/home-http', '/opt/home/bin/home-http-../other']:
            self.http['connect'] = path
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.install(digest)
        self.assertEqual((self.live / 'home-http').read_bytes(), b'old home-http')
        self.assertEqual(connector.read_bytes(), b'unrelated custom binary')
        self.assertFalse(self.restarts)

    def test_http_only_does_not_start_disabled_connector(self):
        self.active.remove('home-http-connect')
        self.db.unlink()
        self.install(self.release('home-http'), 'home-http')
        self.assertEqual(set(self.restarts[0]), {'home-http-local', 'home-http-transport'})
        self.assertEqual((self.live / 'homed').read_bytes(), b'old homed')
        self.assertFalse(self.db.exists())

    def test_controller_update_without_migration_does_not_duplicate_database(self):
        with sqlite3.connect(self.db) as db:
            db.execute('INSERT INTO schema_migrations VALUES(5)')
        db.close()
        self.install(self.release('homed'), 'homed')
        self.assertEqual(self.restarts, [['homed']])
        self.assertEqual((self.live / 'omni-infer').read_bytes(), b'new omni-infer')
        self.assertFalse(any(self.root.glob('.previous-*/homed.db')))

    def test_worker_repair_does_not_restart_the_controller_or_touch_history(self):
        controller = self.live / 'homed'
        original = controller.stat().st_ino
        (self.stage / 'homed').write_bytes(controller.read_bytes())
        self.db.unlink()
        with patch.object(self.board, 'upgrade_meter_status', side_effect=AssertionError('unneeded checkpoint')):
            self.install(self.release('homed'), 'homed')
        self.assertEqual(controller.stat().st_ino, original)
        self.assertEqual((self.live / 'omni-infer').read_bytes(), b'new omni-infer')
        self.assertEqual(self.restarts, [['homed-assistant']])
        self.verify_agent.assert_called_once_with(controller)

    def test_unprovisioned_board_does_not_gain_a_worker(self):
        self.active.remove('homed-assistant')
        (self.live / 'omni-infer').unlink()
        (self.stage / 'omni-infer').unlink()
        self.install(self.release('homed'), 'homed')
        self.assertFalse((self.live / 'omni-infer').exists())
        self.assertEqual(self.restarts, [['homed']])
        self.verify_agent.assert_not_called()

    def test_new_or_changed_worker_after_staging_prevents_split_upgrade(self):
        self.active.remove('homed-assistant')
        worker = self.live / 'omni-infer'
        worker.unlink()
        digest = self.release('homed')
        worker.write_bytes(b'installed after staging')
        with self.assertRaises(ValueError):
            self.install(digest, 'homed')
        digest = self.release('homed')
        worker.write_bytes(b'concurrent worker update')
        with self.assertRaises(ValueError):
            self.install(digest, 'homed')
        self.assertEqual((self.live / 'homed').read_bytes(), b'old homed')
        self.assertFalse(self.restarts)

    def test_worker_readiness_failure_rolls_back_the_pair(self):
        self.verify_agent.side_effect = RuntimeError('worker incompatible')
        with self.assertRaisesRegex(RuntimeError, 'worker incompatible'):
            self.install(self.release('homed'), 'homed')
        self.assertEqual((self.live / 'homed').read_bytes(), b'old homed')
        self.assertEqual((self.live / 'omni-infer').read_bytes(), b'old omni-infer')
        self.assertEqual(self.restarts, [['homed'], ['homed']])

    def test_staged_symlink_is_not_followed_even_if_its_contents_match(self):
        digest = self.release()
        upload = self.stage / 'homed'
        upload.rename(self.root / 'other')
        upload.symlink_to(self.root / 'other')
        with self.assertRaises(OSError):
            self.install(digest)
        self.assertFalse(self.restarts)
        self.assertEqual((self.live / 'homed').read_bytes(), b'old homed')

    def test_tampering_stale_release_and_component_mismatch_stop_before_replace(self):
        digest = self.release()
        with self.assertRaises(ValueError):
            self.install(digest, 'homed')
        (self.stage / 'manifest.json').write_text('{}')
        with self.assertRaises(ValueError):
            self.install(digest)
        digest = self.release()
        (self.stage / 'home-http').write_bytes(b'corrupt')
        with self.assertRaises(ValueError):
            self.install(digest)
        digest = self.release()
        (self.live / 'home-http').write_bytes(b'concurrent deployment')
        with self.assertRaises(ValueError):
            self.install(digest)
        self.assertEqual((self.live / 'homed').read_bytes(), b'old homed')
        self.assertEqual((self.live / 'home-http').read_bytes(), b'concurrent deployment')
        self.assertFalse(self.restarts)

    def test_readiness_failure_restores_both_binaries_and_restarts_old_set(self):
        connector = self.connector_copy()
        old_inode = connector.stat().st_ino
        self.verify_running_mock.side_effect = [RuntimeError('socket unavailable'), None]
        with self.assertRaisesRegex(RuntimeError, 'socket unavailable'):
            self.install(self.release())
        self.assertEqual((self.live / 'homed').read_bytes(), b'old homed')
        self.assertEqual((self.live / 'omni-infer').read_bytes(), b'old omni-infer')
        self.assertEqual((self.live / 'home-http').read_bytes(), b'old home-http')
        self.assertEqual(connector.stat().st_ino, old_inode)
        self.assertEqual(len(self.restarts), 2)
        self.assertEqual(self.restarts[0], self.restarts[1])

    def test_dns_rejection_keeps_the_running_resolver(self):
        self.validate_dns_mock.side_effect = RuntimeError('invalid resolver configuration')
        with self.assertRaisesRegex(RuntimeError, 'invalid resolver configuration'):
            self.install(self.release('dnsd'), 'dnsd')
        self.assertFalse(self.restarts)
        self.assertEqual((self.live / 'dnsd').read_bytes(), b'old dnsd')


if __name__ == '__main__':
    unittest.main()

import io
import runpy
import sys
import tempfile
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


SCRIPT = Path(__file__).with_name('deploy.py').resolve()
PARENT, NEW, OTHER = 'a' * 40, 'b' * 40, 'c' * 40
SOURCE = 'rust/home-http/src/replica/history/storage.rs'
APP = 'hearth/src/App.svelte'


def info(head=NEW, stage='RUNNING', running=NEW):
    return SimpleNamespace(id='mfuntowicz/home', private=True, sdk='docker',
                           host='https://mfuntowicz-home.hf.space', sha=head,
                           runtime=SimpleNamespace(stage=stage, raw={'sha': running}))


class Hub:
    def __init__(self):
        self.current = info(PARENT, running=PARENT)
        self.pending = [info()]
        self.commits = []
        self.now = 0

    def space_info(self, repo_id, *, files_metadata=False, timeout):
        assert repo_id == 'mfuntowicz/home'
        assert 0 < timeout <= 60
        return self.current if files_metadata else self.pending.pop(0)

    def create_commit(self, *, repo_id, repo_type, parent_commit, operations, commit_message):
        assert (repo_id, repo_type) == ('mfuntowicz/home', 'space')
        self.commits.append((parent_commit, list(operations)))
        if parent_commit != self.current.sha or self.race:
            raise OSError('private response body')
        return SimpleNamespace(oid=NEW)

    def sleep(self, seconds):
        self.now += seconds

    race = False


class DeployTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch('logging.disable'))
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(chdir(root))
        self.hub = Hub()
        self.output = io.StringIO()
        self.enterContext(redirect_stdout(self.output))
        self.enterContext(redirect_stderr(self.output))
        # Git object ID for b'hello\n'. No real source contents, authentication or network.
        paths = ['.dockerignore', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
                 'deploy/space/Dockerfile', 'rust/home-http/build.rs', 'rust/home-http/Cargo.toml',
                 'rust/home-http/src/main.rs', SOURCE, 'hearth/package.json', 'hearth/bun.lock',
                 'hearth/index.html', 'hearth/vite.config.js']
        checkout = SCRIPT.parents[2]
        paths.extend(str(p.relative_to(checkout)) for p in (checkout / 'hearth/src').rglob('*')
                     if p.suffix in ('.js', '.svelte') and p.is_file())
        self.hub.current.siblings = [SimpleNamespace(rfilename='README.md', blob_id=OTHER)]
        for name in paths:
            path = Path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'hello\n')
            target = 'Dockerfile' if name == 'deploy/space/Dockerfile' else name
            self.hub.current.siblings.append(SimpleNamespace(
                rfilename=target, blob_id='ce013625030ba8dba906f756967f9e9ca394464a'))

    def deploy(self, *args):
        def client(*, endpoint, token):
            self.assertEqual(endpoint, 'https://huggingface.co')
            self.assertIs(token, True)
            return self.hub

        fake = SimpleNamespace(HfApi=client, CommitOperationAdd=SimpleNamespace)
        with patch.dict(sys.modules, huggingface_hub=fake), patch.object(sys, 'argv', [str(SCRIPT), *args]), \
             patch('time.sleep', self.hub.sleep), patch('time.monotonic', lambda: self.hub.now):
            runpy.run_path(str(SCRIPT), run_name='__main__')

    def test_only_changed_production_inputs_are_committed(self):
        janitor = [
            'hearth/src/lib/dashboard/Network.svelte', 'hearth/src/lib/dashboard/Rooms.svelte',
            'hearth/src/lib/janitor/Janitor.svelte', 'hearth/src/lib/janitor/session.svelte.js',
            'hearth/src/lib/domain/janitorGateway.js',
        ]
        for name in (SOURCE, APP, *janitor, 'deploy/space/Dockerfile', '.dockerignore'):
            Path(name).write_bytes(b'changed\n')
        for name in ('ui/src/main.js', 'hearth/tools/model.js', 'hearth/src/.private/x.js',
                     'hearth/src/note.js', 'hearth/src/mock.test.js', 'hearth/.env', 'hearth/dist/app.js',
                     'rust/home-http/src/weather/tests.rs', 'rust/home-http/src/.env.rs',
                     'rust/home-http/src/tests/x.rs', 'rust/home-http/src/key.pem', 'README.md'):
            Path(name).parent.mkdir(parents=True, exist_ok=True)
            Path(name).write_bytes(b'private')
        self.deploy()
        [(parent, adds)] = self.hub.commits
        self.assertEqual(parent, PARENT)
        self.assertCountEqual([op.path_in_repo for op in adds], [SOURCE, APP, *janitor, 'Dockerfile', '.dockerignore'])
        self.assertTrue(all(op.path_or_fileobj == b'changed\n' for op in adds))

    def test_dry_run_prints_only_paths_without_commit_or_wait(self):
        Path(SOURCE).write_bytes(b'private')
        self.hub.pending = []
        self.deploy('--dry-run')
        self.assertEqual(self.output.getvalue().splitlines(), [SOURCE])
        self.assertFalse(self.hub.commits)

    def test_no_changes_still_requires_running_head(self):
        self.hub.current.runtime.raw = {}
        self.hub.pending = [info(PARENT, running=PARENT)]
        self.deploy()
        self.assertFalse(self.hub.commits)
        self.assertFalse(self.hub.pending)

    def test_missing_blob_id_cannot_turn_into_a_reupload(self):
        next(s for s in self.hub.current.siblings if s.rfilename == SOURCE).blob_id = None
        with self.assertRaises(SystemExit):
            self.deploy()
        self.assertFalse(self.hub.commits)

    def test_rejects_wrong_destination_and_missing_parent(self):
        Path(SOURCE).write_bytes(b'changed')
        for field, value in [('private', False), ('sdk', 'gradio'), ('id', 'other/home'),
                             ('host', 'https://other.hf.space'), ('sha', None)]:
            with self.subTest(field=field), patch.object(self.hub.current, field, value), self.assertRaises(SystemExit):
                self.deploy()
        self.assertFalse(self.hub.commits)

    def test_rejects_symlinked_files_and_directories(self):
        for path in (Path(APP), Path('rust/home-http/src/replica')):
            original = path.rename('outside')
            path.symlink_to(original.absolute())
            with self.subTest(path=path), self.assertRaises(SystemExit):
                self.deploy()
            path.unlink()
            original.rename(path)
        self.assertFalse(self.hub.commits)

    def test_parent_race_is_not_retried_or_disclosed(self):
        self.hub.race = True
        Path(SOURCE).write_bytes(b'changed')
        with self.assertRaises(SystemExit) as failure:
            self.deploy()
        self.assertEqual(len(self.hub.commits), 1)
        self.assertNotIn('private response body', str(failure.exception) + self.output.getvalue())

    def test_waits_past_old_running_and_building(self):
        Path(SOURCE).write_bytes(b'changed')
        self.hub.pending = [info(running=PARENT), info(stage='RUNNING_BUILDING'), info()]
        self.deploy()
        self.assertFalse(self.hub.pending)
        self.assertGreater(self.hub.now, 0)

    def test_replaced_head_and_terminal_errors_fail_immediately(self):
        Path(SOURCE).write_bytes(b'changed')
        for status in (info(OTHER), info(stage='BUILD_ERROR'), info(stage='RUNTIME_ERROR')):
            self.hub.pending = [status]
            with self.subTest(status=status), self.assertRaises(SystemExit):
                self.deploy()
        self.assertEqual(self.hub.now, 0)

    def test_missing_runtime_revision_times_out(self):
        Path(SOURCE).write_bytes(b'changed')
        self.hub.pending = [info(running=None)] * 1000
        with self.assertRaisesRegex(SystemExit, 'timed out'):
            self.deploy()
        self.assertTrue(0 < self.hub.now <= 1800)


if __name__ == '__main__':
    unittest.main()

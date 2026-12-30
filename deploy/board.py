#!/usr/bin/env python3
"""Update a manually installed VENTUNO Q. The sudo program comes from this checkout, not /tmp."""

import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

COMPONENTS = {'board': ('homed', 'home-http'), 'homed': ('homed',),
              'home-http': ('home-http',), 'dnsd': ('dnsd',)}
SERVICES = {'home-http-transport': 'home-http', 'homed': 'homed',
            'home-http-local': 'home-http', 'home-http-connect': 'home-http', 'dnsd': 'dnsd'}
ASSISTANT = 'homed-assistant'
WORKER = 'omni-infer'
BASE = Path('/opt/home')
DB = Path('/var/lib/home/homed.db')
CONNECTOR = 'home-http-connect'
HISTORY = Path('/var/lib/home-http-connect/history.json')
WORKERS = {}
SSH = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ForwardAgent=no',
       '-o', 'ConnectTimeout=10']


def sha(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


def binaries(component, with_assistant):
    names = COMPONENTS[component]
    return (*names, WORKER) if with_assistant and 'homed' in names else names


def manifest(component, directory, previous):
    files = {name: sha(directory / name) for name in binaries(component, WORKER in previous)}
    return json.dumps({'component': component, 'previous': previous, 'files': files,
                       'created': time.time_ns()}, sort_keys=True).encode()


def active(unit):
    return subprocess.run(['systemctl', 'is-active', '--quiet', unit + '.service']).returncode == 0


def restart(units):
    subprocess.run(['systemctl', 'restart', *(u + '.service' for u in units)], check=True)


def service_binary(unit):
    binary = SERVICES[unit]
    if binary != 'home-http':
        return binary
    # A systemd drop-in may launch a separate copy of the HTTP binary. Only
    # accept a direct invocation of the selected role under the installation.
    start = subprocess.check_output(['systemctl', 'show', '-p', 'ExecStart', '--value', unit + '.service'], text=True)
    match = re.fullmatch(
        r'\{\s+path=(/opt/home/bin/(home-http(?:-[a-zA-Z0-9_-]+)?))\s+;\s+argv\[\]=\1\s+(\w+)\s+;[^{}]*\}\s*',
        start,
    )
    if not match or match[3] != unit.removeprefix('home-http-'):
        raise ValueError(f'Unsupported ExecStart for {unit}; review its systemd override')
    return match[2]


def verify_running(units):
    # Type=exec doesn't wait for IPC readiness. The assistant follows homed via
    # PartOf and only signals readiness once its model has loaded.
    sockets = []
    if 'homed' in units:
        sockets.extend(['/run/homed/local.sock', '/run/homed/remote.sock'])
    if 'home-http-transport' in units:
        sockets.append('/run/home-http-transport/transport.sock')
    deadline = time.monotonic() + (185 if ASSISTANT in units else 20)
    while True:
        if all(active(u) for u in units) and all(Path(s).is_socket() for s in sockets):
            break
        if time.monotonic() >= deadline:
            raise RuntimeError('Timed out waiting for services and IPC sockets')
        time.sleep(0.5)
    for unit, binary in units.items():
        state = subprocess.check_output(['systemctl', 'show', '-p', 'MainPID,NRestarts', unit + '.service'], text=True)
        fields = dict(line.split('=', 1) for line in state.splitlines())
        exe = Path('/proc') / fields['MainPID'] / 'exe'
        if fields['NRestarts'] != '0':
            raise RuntimeError(f'{unit} restarted unexpectedly')
        if not exe.samefile(BASE / 'bin' / binary):
            raise RuntimeError(f'{unit} is not running the installed {binary}')


def verify_agent(binary):
    # Service readiness proves the model loaded, not that the CLI can speak
    # to it. The unprivileged CLI checks both peers before reading /exit.
    result = subprocess.run(
        ['/usr/sbin/runuser', '-u', 'homed', '--', str(binary), 'agent', '--connect'],
        input=b'/exit\n', cwd='/', env={'PATH': '/usr/bin:/bin'},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
    )
    if result.returncode:
        raise RuntimeError('Trusted local assistant handshake failed')


def validate_dns(binary):
    result = subprocess.run(['runuser', '-u', 'dnsd', '--', str(binary), 'validate-config',
                             '--config', '/etc/dnsd/dnsd.json'], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=15)
    if result.returncode:
        raise RuntimeError('DNS configuration rejected; current resolver left running')


def backup_before_migration(db, backup):
    with contextlib.closing(sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)) as src:
        version, = src.execute('SELECT max(version) FROM schema_migrations').fetchone()
        if version == 5:
            return
        if version not in (1, 2, 3, 4):
            raise ValueError('Unexpected controller schema; refusing upgrade')
        if shutil.disk_usage(backup).free < db.stat().st_size + 512 * 1024**2:
            raise RuntimeError('Insufficient space for the pre-migration backup')
        deadline = time.monotonic() + 120

        def progress(status, remaining, total):
            if time.monotonic() > deadline:
                raise TimeoutError('Online database backup timed out')

        with contextlib.closing(sqlite3.connect(backup / 'homed.db')) as copy:
            src.backup(copy, pages=1024, progress=progress)
        print('Private pre-migration SQLite backup completed.', flush=True)


def open_upload(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError('Expected a regular release file')
    return fd


def copy_binary(source, destination, expected):
    digest = hashlib.sha256()
    with open(source, 'rb', opener=open_upload) as src, destination.open('xb') as dst:
        while chunk := src.read(1024 * 1024):
            if dst.tell() + len(chunk) > 128 * 1024**2:
                raise ValueError('Oversized binary in staging directory')
            digest.update(chunk)
            dst.write(chunk)
        if digest.hexdigest() != expected:
            raise ValueError(f'Staged {source.name} failed verification')
        os.fchmod(dst.fileno(), 0o755)
        dst.flush()
        os.fsync(dst.fileno())


def worker(account, operation, payload=None):
    # Each account reads only its own files. The parent brokers a private pipe;
    # never put a reading, binding, credential or checkpoint on the command line.
    result = subprocess.run(
        ['/usr/bin/python3', '-I', '-c', WORKERS[account], operation],
        user=account, group=account, extra_groups=(), cwd='/', env={'PATH': '/usr/bin:/bin'},
        input=json.dumps(payload), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=20,
    )
    if result.returncode:
        if account == 'homed':
            raise RuntimeError('Cannot read confirmed samples for the current projection and meter')
        raise RuntimeError('History checkpoint unavailable, incompatible, changed or not writable; do not delete it')
    return json.loads(result.stdout)


def check_history_service():
    settings = subprocess.check_output(
        ['systemctl', 'show', '-p', 'User,StateDirectory', CONNECTOR + '.service'], text=True)
    fields = dict(line.split('=', 1) for line in settings.splitlines())
    if fields.get('User') != CONNECTOR or fields.get('StateDirectory') != CONNECTOR:
        raise RuntimeError('Expected the dedicated connector account and standard private state directory')


def meter_status():
    check_history_service()
    current = worker(CONNECTOR, 'inspect')
    age = time.time_ns() - current['stamp'][1]
    if not 0 <= age <= 180 * 10**9:
        raise RuntimeError('Connector is not maintaining a recent checkpoint; check the service before recovery')
    return current


def upgrade_meter_status():
    if not active(CONNECTOR):
        return None
    try:
        HISTORY.lstat()
    except FileNotFoundError:
        return None  # History is optional.
    check_history_service()
    return worker(CONNECTOR, 'upgrade')


def read_meter(scope):
    return worker('homed', '--read-recovery', {'board': scope['board'], 'binding': scope['binding']})


def merge_meter(scope, rows, *, apply):
    return worker(CONNECTOR, 'merge' if apply else 'preview', {'scope': scope, 'rows': rows})


def verify_meter_retention(before, after, now):
    # A legitimate controller reboot changes the epoch, not the export policy.
    if any(before['scope'][k] != after['scope'][k] for k in ('board', 'grant', 'binding')):
        raise RuntimeError('History authorization or meter changed; old readings cannot be replayed')
    retained = {t // 60_000 for t in after['times']}
    if any(t >= now - 1442 * 60_000 and t // 60_000 not in retained for t in before['times']):
        raise RuntimeError('Energy history was not retained. Check permissions before running make recover-energy.')


def confirm_checkpoint(before, *, since_ns=0, controller_restarted=False):
    # Meter-only installations may not save again until the next UTC minute.
    # Never accept a write from the old process during release preparation.
    deadline = time.monotonic() + 90
    while True:
        after = worker(CONNECTOR, 'inspect')
        modified = after['stamp'][1]
        if (after['stamp'] != before['stamp'] and since_ns <= modified <= time.time_ns()
                and (not controller_restarted or before['scope']['epoch'] != after['scope']['epoch'])):
            verify_meter_retention(before, after, time.time_ns() // 1_000_000)
            print(f"Connector wrote and retained {len(after['times'])} Energy samples.", flush=True)
            return
        if time.monotonic() >= deadline:
            raise RuntimeError('Connector has not written a fresh checkpoint; recovery not confirmed')
        time.sleep(0.5)


def set_connector(operation):
    subprocess.run(['systemctl', operation, CONNECTOR + '.service'], check=True)


def recover_energy(*, preview):
    if not active('homed') or not active(CONNECTOR):
        raise RuntimeError('Recovery requires both the controller and connector to be active')
    scope = meter_status()['scope']
    data = read_meter(scope)
    print(f"Yesterday (Europe/Paris): {data['yesterday']} local minutes with confirmed meter triples.", flush=True)
    if not data['yesterday']:
        if not data['rows']:
            raise RuntimeError('No confirmed synchronized Energy minutes were found for yesterday or the rolling day')
        print('No confirmed Energy minutes for yesterday; only today can be repaired.', flush=True)
    proposed = merge_meter(scope, data['rows'], apply=False)
    print(f"Rolling Space window: {proposed['added']} missing meter minutes available.", flush=True)
    if preview or not proposed['added']:
        return
    # SQLite and the preview are complete before interrupting the connector.
    # Always bring the previously active service back, even on ENOSPC.
    # Defer terminal interrupts through the stop/start pair. A partial write
    # must leave either the original or the complete replacement in place.
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGQUIT, signal.SIGTERM})
    try:
        try:
            set_connector('stop')
            state = subprocess.check_output(
                ['systemctl', 'show', '-p', 'ActiveState', '--value', CONNECTOR + '.service'], text=True)
            if state.strip() != 'inactive':
                raise RuntimeError('Connector not stopped; refusing a concurrent checkpoint change')
            repaired = merge_meter(scope, data['rows'], apply=True)
        finally:
            set_connector('start')
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    print(f"Added {repaired['added']} missing minutes. Verifying connector restart...", flush=True)
    confirm_checkpoint(repaired)


def install(component, digest, stage, base, db, *, preview=False):
    with open(stage / 'manifest.json', 'rb', opener=open_upload) as file:
        raw = file.read(4097)
    if len(raw) > 4096 or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('Release manifest checksum mismatch')
    release = json.loads(raw)
    if release['component'] != component:
        raise ValueError('Staged component does not match request')
    live = base / 'bin'
    names = binaries(component, (live / WORKER).exists())
    if set(release['previous']) != set(names) or set(release['files']) != set(names):
        raise ValueError('Installed components changed since staging; rebuild the release')
    units = [u for u, binary in SERVICES.items() if binary in names and active(u)]
    if not units or ('homed' in names and 'homed' not in units):
        raise RuntimeError('No running installation for this update')
    watch = {unit: service_binary(unit) for unit in units}
    destinations = {name: name for name in names}
    for unit, filename in watch.items():
        destinations[filename] = SERVICES[unit]
    for filename, source in destinations.items():
        current = live / filename
        if current.is_symlink() or sha(current) != release['previous'][source]:
            raise ValueError(f'Installed {filename} differs from the expected {source}; review before updating')
    if 'homed' in units and active(ASSISTANT):
        if WORKER not in names:
            raise ValueError('Active assistant has no installed worker')
        watch[ASSISTANT] = WORKER

    # A worker repair must not reboot a byte-identical controller. When both
    # change, systemd PartOf already restarts the assistant with homed.
    destinations = {f: s for f, s in destinations.items() if release['files'][s] != release['previous'][s]}
    units = [u for u, f in watch.items() if f in destinations]
    if 'homed' in units and ASSISTANT in units:
        units.remove(ASSISTANT)
    if preview:
        for name in names:
            if sha(stage / name) != release['files'][name]:
                raise ValueError(f'Staged {name} failed verification')
        print('Verified destinations:', *destinations)
        print('Would restart:', *units)
        return
    if not destinations:
        print('Installed binaries are already current.')
        return
    history = upgrade_meter_status() if {'homed', 'home-http'}.intersection(destinations) else None
    with tempfile.TemporaryDirectory(dir=base, prefix='.next-') as tmp:
        work = Path(tmp)
        for name in dict.fromkeys(destinations.values()):
            copy_binary(stage / name, work / name, release['files'][name])
        for filename, source in destinations.items():
            if filename != source:
                os.link(work / source, work / filename)
        if 'dnsd' in names:
            work.chmod(0o711)
            validate_dns(work / 'dnsd')
        backup = Path(tempfile.mkdtemp(dir=base, prefix='.previous-'))
        print(f'Private rollback directory: {backup}', flush=True)
        if 'homed' in destinations:
            backup_before_migration(db, backup)
        for name in destinations:
            os.link(live / name, backup / name)
        replaced = []
        try:
            for name in destinations:
                os.replace(work / name, live / name)
                replaced.append(name)
            if units:
                restart(units)
            verify_running(watch)
            if ASSISTANT in watch:
                verify_agent(live / 'homed')
        except BaseException:
            # Never rewind the live database or replay an old history checkpoint.
            for name in replaced:
                os.replace(backup / name, live / name)
            if replaced:
                if units:
                    restart(units)
                verify_running(watch)
                print('Restored the previous executables.', file=sys.stderr)
            raise
    # Never roll back binaries, permissions or data to force a history replay.
    if history is not None:
        confirm_checkpoint(history, since_ns=time.time_ns(), controller_restarted='homed' in units)
    print('Running:', *watch, flush=True)


def clean_upload(host, component, digest):
    directory = f'/tmp/home-deploy-{digest}'
    files = ' '.join((*binaries(component, True), 'manifest.json'))
    if subprocess.run(['ssh', *SSH, host, f'cd {directory} && rm -f -- {files} && rmdir {directory}']).returncode:
        print(f'Could not clean staging directory {directory}', file=sys.stderr)


def stage_release(component, host):
    names = COMPONENTS[component]
    package = 'dnsd' if component == 'dnsd' else 'homed'
    probe = ('set -eu; test "$(uname -m)" = aarch64; '
             f'if dpkg-query -W -f=\'${{Status}}\' {package} 2>/dev/null | grep -q "install ok installed"; '
             'then echo "Use APT for packaged installations" >&2; exit 1; fi; '
             'cd /opt/home/bin; sha256sum ' + ' '.join(names))
    if 'homed' in names:
        probe += '; if test -e omni-infer; then sha256sum omni-infer; fi'
    ssh = ['ssh', *SSH, host]
    hashes = subprocess.check_output([*ssh, probe], text=True)
    previous = {name: value for value, name in (line.split() for line in hashes.splitlines())}
    names = binaries(component, WORKER in previous)
    options = ['--with-assistant'] if WORKER in names else []
    with tempfile.TemporaryDirectory(prefix='home-board-') as tmp:
        out = Path(tmp)
        subprocess.run(['bash', 'deploy/build-board.sh', *options, component, tmp], check=True)
        raw = manifest(component, out, previous)
        (out / 'manifest.json').write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        directory = f'/tmp/home-deploy-{digest}'
        subprocess.run([*ssh, f'mkdir -m 700 {directory}'], check=True)
        paths = [out / n for n in (*names, 'manifest.json')]
        checksums = ''.join(f'{value}  {name}\n' for name, value in json.loads(raw)['files'].items())
        checksums += f'{digest}  manifest.json\n'
        try:
            subprocess.run(['scp', *SSH, *paths, f'{host}:{directory}/'], check=True)
            subprocess.run([*ssh, f'cd {directory} && sha256sum --status -c -'],
                           input=checksums, text=True, check=True)
        except subprocess.CalledProcessError:
            clean_upload(host, component, digest)
            raise
    print(f'Verified upload to {host}.', flush=True)
    return digest


def privileged_command(program, host, *arguments):
    terminal = sys.stdin.isatty()
    sudo = ['sudo'] if terminal else ['sudo', '-n']
    scripts = Path(__file__).parent
    sources = [(scripts / 'recover_energy.py').read_text()]
    if arguments[0] == '--recover-energy':
        sources.append((scripts / 'seed_meter_history.py').read_text())
    command = shlex.join([*sudo, '--', *program, *arguments, *sources])
    return subprocess.run(['ssh', *SSH, '-t' if terminal else '-T', host, command]).returncode


def deploy(component):
    host = os.environ.get('DEPLOY_HOST', 'ventuno')
    digest = os.environ.get('STAGED', '')
    stage_only = os.environ.get('STAGE_ONLY', '0')
    if not re.fullmatch(r'(?:[\w.]+@)?[a-zA-Z0-9][a-zA-Z0-9_.-]*', host):
        raise ValueError('Invalid DEPLOY_HOST; use a trusted SSH alias')
    if digest and not re.fullmatch('[a-f0-9]{64}', digest):
        raise ValueError('Invalid staged release ID')
    if stage_only not in ('0', '1') or (digest and stage_only == '1'):
        raise ValueError('Use either STAGE_ONLY=1 or STAGED=<release ID>')
    program = ['/usr/bin/python3', '-I', '-c', Path(__file__).read_text()]
    if component == 'recover-energy':
        if digest or stage_only == '1' or os.environ.get('DRY_RUN', '0') not in ('0', '1'):
            raise ValueError('Use make recover-energy [DRY_RUN=1]')
        action = 'preview' if os.environ.get('DRY_RUN') == '1' else 'apply'
        if action == 'apply':
            print('Owner recovery: share missing Energy minutes with current viewers; '
                  'briefly stop the connector and revoke live remote grants.', flush=True)
        if privileged_command(program, host, '--recover-energy', action):
            raise RuntimeError('Energy recovery not confirmed. Check the connector and use DRY_RUN=1 before retrying.')
        return
    print('Binaries:', *COMPONENTS[component], flush=True)
    if 'homed' in COMPONENTS[component]:
        print('Includes the matching omni-infer worker if installed.', flush=True)
    if os.environ.get('DRY_RUN') == '1':
        if digest:
            command = shlex.join([*program, '--preview', component, digest])
            if subprocess.run(['ssh', *SSH, '-T', host, command]).returncode:
                raise RuntimeError('Staged deployment preflight failed; nothing changed')
        else:
            print(f'Would update active services on {host}; no build, transfer or restart.')
        return
    if not digest:
        digest = stage_release(component, host)
    resume = f'make deploy {component} STAGED={digest}'
    if host != 'ventuno':
        resume += f' DEPLOY_HOST={host}'
    if stage_only == '1':
        print('Activate from this checkout:', resume)
        return
    if privileged_command(program, host, '--activate', component, digest):
        raise RuntimeError(f'Activation not confirmed. Check the board before retrying in a terminal:\n{resume}')
    clean_upload(host, component, digest)


def maintain(action, option, argument, checkpoint_worker):
    if os.geteuid() != 0 or platform.machine() != 'aarch64':
        raise ValueError('Expected privileged board maintenance')
    WORKERS[CONNECTOR] = checkpoint_worker
    os.umask(0o077)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    # A dropped SSH session must not interrupt a swap or its recovery.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    with open('/run/home-deploy.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == '--recover-energy':
            if option not in ('preview', 'apply'):
                raise ValueError('Expected preview or apply')
            WORKERS['homed'] = argument
            recover_energy(preview=option == 'preview')
        else:
            if option not in COMPONENTS or not re.fullmatch('[a-f0-9]{64}', argument):
                raise ValueError('Expected verified release ID')
            install(option, argument, Path(f'/tmp/home-deploy-{argument}'), BASE, DB)


if __name__ == '__main__':
    try:
        if sys.argv[1] == '--preview':
            component, digest = sys.argv[2:]
            install(component, digest, Path(f'/tmp/home-deploy-{digest}'), BASE, DB, preview=True)
        elif sys.argv[1] == '--activate':
            maintain(*sys.argv[1:])
        elif sys.argv[1] == '--recover-energy':
            _, action, mode, checkpoint, reader = sys.argv
            maintain(action, mode, reader, checkpoint)
        else:
            deploy(sys.argv[1])
    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as error:
        sys.exit(f'Deploy: {error}')

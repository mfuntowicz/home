#!/usr/bin/env python3
"""Publish the Docker build inputs from the checkout root to the private Home Space."""

import argparse
import hashlib
import logging
import re
import time
from pathlib import Path

from huggingface_hub import CommitOperationAdd, HfApi


SPACE = 'mfuntowicz/home'
HOST = 'https://mfuntowicz-home.hf.space'
DOCKERFILE = 'deploy/space/Dockerfile'

# Only the files imported by Hearth's production entry point. Never upload the
# prototype, local renderings, tools, or arbitrary new files under src/.
INPUTS = {
    '.': f'Cargo.toml Cargo.lock rust-toolchain.toml .dockerignore {DOCKERFILE}',
    'rust/home-http': 'Cargo.toml build.rs',
    'hearth': 'package.json bun.lock index.html vite.config.js',
    'hearth/src': 'main.js App.svelte AuthGate.svelte house.js',
    'hearth/src/lib/activity': 'LiveActivity.svelte NotificationList.svelte SuggestionCard.svelte TaskList.svelte WeekAgenda.svelte',
    'hearth/src/lib/controls': 'ClimateControl.svelte CoverControl.svelte LightControl.svelte PercentSlider.svelte RoomInspector.svelte SolarInspector.svelte ToolBar.svelte',
    'hearth/src/lib/dashboard': 'ActionFeedback.svelte Dashboard.svelte Masthead.svelte Network.svelte Rooms.svelte SceneBar.svelte',
    'hearth/src/lib/dns': 'DnsPanel.svelte DnsPlot.svelte',
    'hearth/src/lib/domain': ('cameraGate.js contracts.js demoNetwork.js dnsHistory.js dnsWindow.js fixtureGateway.js fixtures.js '
                              'gateway.js homeState.js ids.js janitorGateway.js meterWindow.js reducer.js scenes.js shellyMeter.js '
                              'spaceEvents.js spaceGateway.js time.js viewModel.js weather.js'),
    'hearth/src/lib/energy': 'EnergyPanel.svelte EnergyPlot.svelte FlowTotals.svelte LiveEnergyPlot.svelte format.js',
    'hearth/src/lib/house': 'CameraControls.svelte HousePanel.svelte HouseViewport.svelte LevelBar.svelte PinLayer.svelte ZonePin.svelte',
    'hearth/src/lib/janitor': 'Janitor.svelte demo.js reading.js session.svelte.js',
    'hearth/src/lib/session': 'home.svelte.js',
    'hearth/src/lib/time': 'ClockFace.svelte DayDetail.svelte ForecastStrip.svelte TimeWeatherCard.svelte',
}


def rust_modules(folder):
    if folder.resolve(strict=True) != folder.absolute():
        raise SystemExit('Refusing symlinked Rust source directory')
    for path in folder.iterdir():
        if not re.fullmatch(r'[a-z][a-z0-9_]*(\.rs)?', path.name) or re.search(r'(^|_)tests?(_|$)', path.stem):
            continue
        if path.suffix == '.rs':
            yield path
        elif path.is_dir():
            yield from rust_modules(path)


def changes(siblings):
    remote = {s.rfilename: s.blob_id for s in siblings}
    paths = [Path(folder, name) for folder, names in INPUTS.items() for name in names.split()]
    paths.extend(rust_modules(Path('rust/home-http/src')))
    for path in sorted(paths):
        if path.resolve(strict=True) != path.absolute() or not path.is_file():
            raise SystemExit('Refusing symlink or non-file in Space build inputs')
        name = 'Dockerfile' if path.as_posix() == DOCKERFILE else path.as_posix()
        if name in remote and not re.fullmatch('[0-9a-f]{40}', remote[name] or ''):
            raise SystemExit('Missing or invalid Space blob ID')
        data = path.read_bytes()
        blob = hashlib.sha1(f'blob {len(data)}\0'.encode(), usedforsecurity=False)
        blob.update(data)
        if blob.hexdigest() != remote.get(name):
            # Commit the exact bytes compared, never reopen a path at upload time.
            yield CommitOperationAdd(path_in_repo=name, path_or_fileobj=data)


def space_info(api, *, metadata=False, timeout=20):
    info = api.space_info(SPACE, files_metadata=metadata, timeout=timeout)
    if (info.id != SPACE or info.private is not True or info.sdk != 'docker' or info.host != HOST
            or not re.fullmatch('[0-9a-f]{40}', info.sha or '')):
        raise SystemExit('Cannot verify private Docker Space or its revision')
    return info


def wait_running(api, revision, info):
    deadline = time.monotonic() + 1200
    while (remaining := deadline - time.monotonic()) > 0:
        if info is None:
            info = space_info(api, timeout=min(20, remaining))
        if info.sha != revision:
            raise SystemExit('Space revision replaced during deployment')
        runtime = info.runtime
        if runtime is not None:
            if runtime.stage == 'RUNNING' and runtime.raw.get('sha') == revision:
                return
            if runtime.stage in ('BUILD_ERROR', 'RUNTIME_ERROR', 'CONFIG_ERROR', 'NO_APP_FILE',
                                  'DELETING', 'STOPPED', 'PAUSED'):
                raise SystemExit(f'Space deployment stopped: {runtime.stage}')
        time.sleep(max(0, min(5, deadline - time.monotonic())))
        info = None
    raise SystemExit('Space deployment timed out waiting for the running revision')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true', help='Only list changed paths')
    args = parser.parse_args()
    api = HfApi(endpoint='https://huggingface.co', token=True)
    info = space_info(api, metadata=True)
    if not info.siblings:
        raise SystemExit('Missing Space file metadata')
    operations = list(changes(info.siblings))
    for op in operations:
        print(op.path_in_repo)
    if args.dry_run:
        return
    revision = info.sha
    if operations:
        commit = api.create_commit(repo_id=SPACE, repo_type='space', parent_commit=revision,
                                   operations=operations, commit_message='Update Home Space build inputs')
        revision = commit.oid
        info = None
    wait_running(api, revision, info)
    print(f'Space running at {revision}')


if __name__ == '__main__':
    logging.disable(logging.CRITICAL)
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        # Hub exceptions can include response bodies. Never retry an ambiguous commit.
        raise SystemExit(f'Space deployment failed ({type(error).__name__})') from None

#!/usr/bin/env python3
"""Restore drill for the home controller (homed).

Proves, offline with the deterministic simulator, that a backup made from a
cleanly stopped homed instance can be restored into a fresh empty directory:

- Seed a Hue + rules + cold-archive instance: drive the hallway rule so devices,
  capabilities, observations, events, a persisted rule and a locally sealed
  archive part exist in SQLite and on disk.
- Back up with SQLite's online Backup API (never a raw live file copy), copy the
  sealed archive spool and record SHA-256 digests in a manifest. Paired
  credentials live in a separate 0600 secret file, not in SQLite.
- Restore into a new empty directory, relocate the spool paths recorded in
  archive_jobs, start homed with no --config and no --rules arguments, and
  verify devices, capabilities, state, rules, explain output and archives are
  recovered without duplicates. Verify credential values are absent from every
  database copy and log.
- Verify missing or corrupted backups fail honestly, including homed refusing to
  start on a corrupt database.

Standard library only; deterministic; offline. Temporary directories and child
processes are cleaned up in a finally block.
"""

import hashlib
import json
import os
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HOMED = REPO / "zig-out" / "bin" / "homed"
BRIDGE_ID = "001788fffe123456"
UTC_BASE = 1_700_000_000_000
MONO_BASE = 1_000
DAY_MS = 86_400_000
CREDENTIAL_VALUE = "restore-drill-fixture-credential"
HALLWAY_RULE = {
    "v": 1,
    "id": "hallway",
    "when": {"cap": "motion-1", "becomes": True},
    "if": [{"cap": "lux-1", "lt": 40}],
    "then": [{"cap": "lamp-1", "set": True}],
    "release": {
        "when": {"cap": "motion-1", "equals": False, "for_s": 120},
        "then": [{"cap": "lamp-1", "set": False}],
    },
}


class DrillFailure(Exception):
    pass


class RestoreError(Exception):
    pass


def check(condition, label, detail=""):
    if condition:
        print(f"[PASS] {label}", flush=True)
        return
    message = f"[FAIL] {label}" + (f": {detail}" if detail else "")
    print(message, flush=True)
    raise DrillFailure(message)


def atomic_write_json(path, value):
    data = json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
    return data


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Minimal board IPC client (same framing as the other exit tests).

def send_frame(conn, payload):
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    conn.sendall(struct.pack(">I", len(data)) + data)


def recv_exact(conn, count):
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            raise ConnectionError("IPC peer closed the stream")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(conn):
    prefix = recv_exact(conn, 4)
    length = struct.unpack(">I", prefix)[0]
    if length == 0 or length > 262144:
        raise ValueError(f"invalid frame length {length}")
    return json.loads(recv_exact(conn, length).decode("utf-8"))


class Rpc:
    def __init__(self, conn):
        self.conn = conn
        self.snapshot_counter = 0

    def snapshot(self):
        self.snapshot_counter += 1
        request_id = f"req-snap-{self.snapshot_counter}"
        send_frame(self.conn, {
            "v": 1,
            "kind": "snapshot",
            "request_id": request_id,
            "body": {
                "snapshot_id": "snap-request",
                "part": 1,
                "final": True,
                "epoch": "request",
                "revision": "0",
                "areas": [],
                "devices": [],
                "descriptors": [],
                "observations": [],
            },
        })
        parts = []
        while True:
            frame = recv_frame(self.conn)
            if frame.get("kind") == "error":
                raise DrillFailure(f"snapshot error: {frame.get('body')}")
            if frame.get("request_id") != request_id or frame.get("kind") != "snapshot":
                raise DrillFailure(f"unexpected snapshot frame: {frame}")
            body = frame["body"]
            parts.append(body)
            if body["final"]:
                break
        first = parts[0]
        snapshot = {
            "snapshot_id": first["snapshot_id"],
            "epoch": first["epoch"],
            "revision": first["revision"],
            "areas": [],
            "devices": [],
            "descriptors": [],
            "observations": [],
        }
        for index, part in enumerate(parts, start=1):
            if part["part"] != index:
                raise DrillFailure("snapshot parts are not numbered in order")
            if part["snapshot_id"] != first["snapshot_id"]:
                raise DrillFailure("snapshot_id changed between parts")
            if part["epoch"] != first["epoch"] or part["revision"] != first["revision"]:
                raise DrillFailure("snapshot metadata changed between parts")
            if part["final"] != (index == len(parts)):
                raise DrillFailure("snapshot terminal marker is not unique")
            for field in ("areas", "devices", "descriptors", "observations"):
                snapshot[field].extend(part[field])
        return snapshot


def connect_ipc(proc, sock_path, log_path, timeout=20.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            raise DrillFailure(f"homed exited early with code {proc.returncode}: {log_text[-2000:]}")
        if sock_path.exists():
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(5.0)
            try:
                conn.connect(str(sock_path))
                return conn
            except OSError as exc:
                last_error = exc
                conn.close()
        time.sleep(0.05)
    raise DrillFailure(f"timed out waiting for IPC socket {sock_path}: {last_error}")


def wait_until(predicate, timeout, label, interval=0.05):
    deadline = time.monotonic() + timeout
    last_value = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            last_value = value
            if value:
                return value
        except Exception as exc:  # pragma: no cover - diagnostic path
            last_value = repr(exc)
        time.sleep(interval)
    raise DrillFailure(f"timed out waiting for {label}: last={last_value!r}")


# ---------------------------------------------------------------------------
# Simulator driving helpers.

def initial_sim_state():
    return {
        "version": 1,
        "writes": 0,
        "hue": {
            "bridge_name": "Restore Drill Bridge",
            "lights": [{
                "id": "lamp-1",
                "device_id": "dev-lamp-1",
                "name": "Hall lamp",
                "on": False,
                "brightness": 50,
                "mirek": 350,
                "xy": [0.4573, 0.41],
            }],
            "sensors": [
                {
                    "kind": "motion",
                    "id": "motion-1",
                    "device_id": "dev-motion-1",
                    "name": "Hall motion",
                    "motion": False,
                    "motion_valid": True,
                },
                {
                    "kind": "light_level",
                    "id": "lux-1",
                    "device_id": "dev-motion-1",
                    "name": "Hall lux",
                    "light_level": 10,
                },
            ],
        },
    }


def prepare_origin(base):
    base.mkdir(parents=True, exist_ok=True)
    config = [{
        "integration": "hue",
        "external_id": BRIDGE_ID,
        "endpoint": "192.0.2.10",
        "port": 443,
        "secret_scope": "hue",
        "secret_key": "clip_v2",
        "settings": {"bridgeid": BRIDGE_ID},
    }]
    paths = {
        "base": base,
        "config": base / "config.json",
        "secrets": base / "secrets.json",
        "state": base / "sim-state.json",
        "clock": base / "sim-clock.json",
        "rules": base / "rules.json",
        "db": base / "home.db",
        "spool": base / "spool",
        "run": base / "run",
        "sock": base / "run" / "local.sock",
        "log": base / "homed.log",
    }
    paths["spool"].mkdir(parents=True, exist_ok=True)
    atomic_write_json(paths["config"], config)
    atomic_write_json(paths["secrets"], {"hue:clip_v2": CREDENTIAL_VALUE})
    os.chmod(paths["secrets"], 0o600)
    atomic_write_json(paths["state"], initial_sim_state())
    atomic_write_json(paths["clock"], {"mono_ms": MONO_BASE, "utc_ms": UTC_BASE})
    atomic_write_json(paths["rules"], {"rules": [HALLWAY_RULE]})
    return paths


def clean_env(extra=None):
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("HOME_"):
            env.pop(key, None)
    if extra:
        env.update(extra)
    return env


def start_homed(paths, *, config_path=None, rules_path=None):
    paths["run"].mkdir(parents=True, exist_ok=True)
    log_handle = open(paths["log"], "ab")
    command = [
        str(HOMED),
        "--socket-dir", str(paths["run"]),
        "--db", str(paths["db"]),
        "--secrets", str(paths["secrets"]),
        "--simulator-state", str(paths["state"]),
        "--sim-clock", str(paths["clock"]),
        "--refresh-ms", "100",
        "--reconcile-ms", "600000",
        "--history-summary-ms", "1000",
        "--history-purge-ms", "1000",
        "--archive-spool-dir", str(paths["spool"]),
        "--archive-seal-ms", "200",
        "--archive-upload-ms", "0",
    ]
    if config_path is not None:
        command += ["--config", str(config_path)]
    if rules_path is not None:
        command += ["--rules", str(rules_path)]
    proc = subprocess.Popen(
        command,
        cwd=str(REPO),
        env=clean_env(),
        stdout=log_handle,
        stderr=subprocess.STDOUT,
    )
    return proc, log_handle


def stop_homed(proc, log_handle, conn=None):
    if conn is not None:
        try:
            conn.close()
        except OSError:
            pass
    if log_handle is not None:
        try:
            log_handle.close()
        except OSError:
            pass
    if proc is None or proc.poll() is not None:
        return proc.returncode if proc is not None else None
    proc.send_signal(signal.SIGTERM)
    try:
        return proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait(timeout=5)


def write_clock(paths, utc_ms):
    mono_ms = MONO_BASE + (utc_ms - UTC_BASE)
    atomic_write_json(paths["clock"], {"mono_ms": mono_ms, "utc_ms": utc_ms})


def mutate_state(paths, lamp=None, motion=None, lux=None):
    state = read_json(paths["state"])
    for light in state["hue"]["lights"]:
        if light["id"] == "lamp-1" and lamp is not None:
            light["on"] = bool(lamp)
    for sensor in state["hue"]["sensors"]:
        if sensor["id"] == "motion-1" and motion is not None:
            sensor["motion"] = bool(motion)
        elif sensor["id"] == "lux-1" and lux is not None:
            sensor["light_level"] = int(lux)
    atomic_write_json(paths["state"], state)


def advance(paths, utc_ms, lamp=None, motion=None, lux=None):
    write_clock(paths, utc_ms)
    if any(value is not None for value in (lamp, motion, lux)):
        mutate_state(paths, lamp=lamp, motion=motion, lux=lux)


def db_connect(path, readonly=False):
    if readonly:
        return sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True, timeout=10.0)
    return sqlite3.connect(str(path), timeout=10.0)


def db_scalar(path, sql, params=()):
    conn = db_connect(path)
    try:
        row = conn.execute(sql, params).fetchone()
        return row[0] if row else None
    finally:
        conn.close()


def integrity_ok(path):
    try:
        conn = db_connect(path, readonly=True)
        try:
            rows = conn.execute("PRAGMA integrity_check;").fetchall()
            return rows == [("ok",)]
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        return False


# ---------------------------------------------------------------------------
# Backup / restore helpers.

def backup_instance(paths, backup_dir):
    """Make a relocatable backup without secrets in the database."""
    backup_dir.mkdir(parents=True, exist_ok=False)
    backup_db = backup_dir / "home.db"
    backup_spool = backup_dir / "spool"
    backup_spool.mkdir()

    # SQLite online backup API: consistent snapshot (never a raw live copy).
    src = sqlite3.connect(str(paths["db"]), timeout=10.0)
    dst = sqlite3.connect(str(backup_db))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    os.chmod(backup_db, 0o600)

    # Copy paired credentials separately, preserving the 0600 permission.
    backup_secrets = backup_dir / "secrets.json"
    shutil.copyfile(paths["secrets"], backup_secrets)
    os.chmod(backup_secrets, 0o600)

    conn = sqlite3.connect(str(paths["db"]), timeout=10.0)
    try:
        rows = conn.execute(
            "SELECT id, stream, day_utc, part, byte_length, row_count, sha256_hex, status, spool_path "
            "FROM archive_jobs ORDER BY id;"
        ).fetchall()
    finally:
        conn.close()

    archives = []
    for job_id, stream, day_utc, part, byte_length, row_count, digest, status, spool_path in rows:
        if not spool_path:
            continue
        source_file = Path(spool_path)
        if not source_file.is_file():
            source_file = paths["spool"] / job_id
        if not source_file.is_file():
            raise RestoreError(f"cannot back up missing archive spool file {spool_path}")
        dest_file = backup_spool / job_id
        shutil.copyfile(source_file, dest_file)
        os.chmod(dest_file, 0o600)
        file_sha = sha256_file(dest_file)
        size = dest_file.stat().st_size
        if file_sha != digest or size != byte_length:
            raise RestoreError(f"archive spool digest/size mismatch for {job_id}")
        newline_count = dest_file.read_bytes().count(b"\n")
        if newline_count != row_count:
            raise RestoreError(f"archive row count mismatch for {job_id}")
        archives.append({
            "id": job_id,
            "file": f"spool/{job_id}",
            "sha256": file_sha,
            "size": size,
            "stream": stream,
            "day_utc": day_utc,
            "part": part,
            "byte_length": byte_length,
            "row_count": row_count,
            "status": status,
        })

    manifest = {
        "v": 1,
        "created_by": "tests/restore_drill.py",
        "db": {
            "file": "home.db",
            "sha256": sha256_file(backup_db),
            "size": backup_db.stat().st_size,
        },
        "secrets": {
            "file": "secrets.json",
            "separation": "external-file-not-in-db",
            "sha256": sha256_file(backup_secrets),
            "size": backup_secrets.stat().st_size,
        },
        "archive": archives,
    }
    manifest_path = backup_dir / "manifest.json"
    atomic_write_json(manifest_path, manifest)
    os.chmod(manifest_path, 0o600)
    return manifest


def verify_backup(backup_dir):
    backup_dir = Path(backup_dir)
    if not backup_dir.is_dir():
        raise RestoreError("missing backup directory")
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.is_file():
        raise RestoreError("missing backup manifest")
    try:
        manifest = read_json(manifest_path)
    except Exception as exc:
        raise RestoreError(f"invalid backup manifest: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("v") != 1:
        raise RestoreError("unsupported backup manifest version")

    # Database file: digest/size first, then SQLite integrity and schema.
    db_entry = manifest.get("db")
    if not isinstance(db_entry, dict) or not isinstance(db_entry.get("file"), str):
        raise RestoreError("invalid database entry in manifest")
    db_path = backup_dir / db_entry["file"]
    if not db_path.is_file():
        raise RestoreError("missing backup database")
    if db_path.stat().st_size != db_entry.get("size") or sha256_file(db_path) != db_entry.get("sha256"):
        raise RestoreError("corrupt backup database: digest or size mismatch")
    try:
        conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=10.0)
        try:
            rows = conn.execute("PRAGMA integrity_check;").fetchall()
            if rows != [("ok",)]:
                raise RestoreError(f"corrupt backup database: integrity_check returned {rows!r}")
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table';"
                ).fetchall()
            }
            required = {"instances", "devices", "capabilities", "latest", "rules", "archive_jobs"}
            missing = required - tables
            if missing:
                raise RestoreError(f"backup database missing tables: {sorted(missing)}")
            jobs = conn.execute(
                "SELECT id, stream, day_utc, part, byte_length, row_count, sha256_hex, status, spool_path "
                "FROM archive_jobs ORDER BY id;"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        raise RestoreError(f"corrupt backup database: {exc}") from exc

    # Archived sealed files plus their database digests.
    archive_entries = manifest.get("archive")
    if not isinstance(archive_entries, list):
        raise RestoreError("invalid archive entry in manifest")
    by_id = {}
    for entry in archive_entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str) or not isinstance(entry.get("file"), str):
            raise RestoreError("invalid archive manifest entry")
        by_id[entry["id"]] = entry
    expected_jobs = [job for job in jobs if job[8]]
    if sorted(by_id) != sorted(job[0] for job in expected_jobs):
        raise RestoreError("manifest archive list does not match archive_jobs")
    for job_id, stream, day_utc, part, byte_length, row_count, digest, status, spool_path in expected_jobs:
        entry = by_id[job_id]
        archive_path = backup_dir / entry["file"]
        if not archive_path.is_file():
            raise RestoreError(f"missing archived spool file for {job_id}")
        if archive_path.stat().st_size != entry.get("size") or sha256_file(archive_path) != entry.get("sha256"):
            raise RestoreError(f"corrupt archived spool file for {job_id}: digest or size mismatch")
        if sha256_file(archive_path) != digest:
            raise RestoreError(f"corrupt archived spool file for {job_id}: database digest mismatch")
        if archive_path.stat().st_size != byte_length:
            raise RestoreError(f"corrupt archived spool file for {job_id}: byte_length mismatch")
        if archive_path.read_bytes().count(b"\n") != row_count:
            raise RestoreError(f"corrupt archived spool file for {job_id}: row_count mismatch")
        if entry.get("stream") != stream or entry.get("day_utc") != day_utc or entry.get("part") != part:
            raise RestoreError(f"archive metadata mismatch for {job_id}")
        if Path(spool_path).name != job_id:
            raise RestoreError(f"archive spool path does not name job {job_id}")

    # Separate credential file: present, mode 0600 and matching manifest digest.
    secrets_entry = manifest.get("secrets")
    if not isinstance(secrets_entry, dict) or not isinstance(secrets_entry.get("file"), str):
        raise RestoreError("invalid secrets entry in manifest")
    secrets_path = backup_dir / secrets_entry["file"]
    if not secrets_path.is_file():
        raise RestoreError("missing secret backup file")
    mode = stat.S_IMODE(secrets_path.stat().st_mode)
    if mode & 0o077:
        raise RestoreError(f"secret backup file permissions are too broad: {oct(mode)}")
    if secrets_path.stat().st_size != secrets_entry.get("size") or sha256_file(secrets_path) != secrets_entry.get("sha256"):
        raise RestoreError("corrupt secret backup file: digest or size mismatch")
    try:
        secret_object = read_json(secrets_path)
    except Exception as exc:
        raise RestoreError(f"invalid secret backup file: {exc}") from exc
    if not isinstance(secret_object, dict) or not secret_object.get("hue:clip_v2"):
        raise RestoreError("secret backup file is missing the hue:clip_v2 credential")

    return manifest, db_path, secrets_path


def restore_backup(backup_dir, target_dir, *, state_path, clock_path):
    """Restore into a fresh directory and relocate absolute spool paths."""
    target_dir = Path(target_dir)
    if target_dir.exists():
        raise RestoreError("restore target is not a fresh directory")
    manifest, backup_db, backup_secrets = verify_backup(backup_dir)

    target_dir.mkdir(parents=True)
    spool_dir = target_dir / "spool"
    run_dir = target_dir / "run"
    spool_dir.mkdir()
    run_dir.mkdir()

    restored = {
        "base": target_dir,
        "db": target_dir / "home.db",
        "spool": spool_dir,
        "secrets": target_dir / "secrets.json",
        "state": target_dir / "sim-state.json",
        "clock": target_dir / "sim-clock.json",
        "config": target_dir / "config.json",  # intentionally absent
        "rules": target_dir / "rules.json",    # intentionally absent
        "run": run_dir,
        "sock": run_dir / "local.sock",
        "log": target_dir / "homed.log",
    }
    shutil.copyfile(backup_db, restored["db"])
    os.chmod(restored["db"], 0o600)
    shutil.copyfile(backup_secrets, restored["secrets"])
    os.chmod(restored["secrets"], 0o600)
    shutil.copyfile(state_path, restored["state"])
    shutil.copyfile(clock_path, restored["clock"])

    for entry in manifest["archive"]:
        dest = spool_dir / entry["id"]
        shutil.copyfile(Path(backup_dir) / entry["file"], dest)
        os.chmod(dest, 0o600)
        if sha256_file(dest) != entry["sha256"]:
            raise RestoreError(f"restored archive file corrupted for {entry['id']}")

    # archive_jobs.spool_path is persisted as an absolute path. A clean install
    # at a new prefix must relocate these references to the restored spool.
    conn = sqlite3.connect(str(restored["db"]), timeout=10.0)
    try:
        rows = conn.execute("SELECT id, spool_path FROM archive_jobs ORDER BY id;").fetchall()
        for job_id, old_path in rows:
            if not old_path:
                continue
            new_path = str((spool_dir / job_id).resolve())
            if not (spool_dir / job_id).is_file():
                raise RestoreError(f"restored spool file missing for {job_id}")
            conn.execute("UPDATE archive_jobs SET spool_path = ? WHERE id = ?;", (new_path, job_id))
        conn.commit()
    finally:
        conn.close()
    return manifest, restored


# ---------------------------------------------------------------------------
# Drill phases.

def wait_snapshot_ready(rpc, timeout=20.0):
    def ready():
        snapshot = rpc.snapshot()
        targets = set(item["target"] for item in snapshot["observations"])
        if not snapshot["devices"] or not snapshot["descriptors"] or not targets:
            return None
        return snapshot

    return wait_until(ready, timeout, "snapshot devices, descriptors and observations")


def snapshot_fingerprint(snapshot):
    return {
        "device_ids": sorted(item["id"] for item in snapshot["devices"]),
        "descriptor_targets": sorted(item["target"] for item in snapshot["descriptors"]),
    }


def db_fingerprint(db_path):
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    try:
        device_ids = sorted(row[0].hex() for row in conn.execute("SELECT id FROM devices WHERE tombstoned = 0;"))
        capability_ids = sorted(row[0].hex() for row in conn.execute("SELECT id FROM capabilities WHERE tombstoned = 0;"))
        rules = conn.execute(
            "SELECT id, version, definition_json, owner, enabled, tombstoned FROM rules ORDER BY id;"
        ).fetchall()
        instances = conn.execute(
            "SELECT id, integration, external_id, config_version, config_json, secret_ref, enabled, tombstoned "
            "FROM instances ORDER BY id;"
        ).fetchall()
        power_row = conn.execute(
            "SELECT l.reported_bool, l.revision, l.quality, l.source "
            "FROM latest l JOIN capabilities c ON c.id = l.capability_id "
            "WHERE c.endpoint = 'lamp-1' AND c.kind = 'power' AND c.tombstoned = 0;"
        ).fetchone()
        power_id = conn.execute(
            "SELECT lower(hex(id)) FROM capabilities "
            "WHERE endpoint = 'lamp-1' AND kind = 'power' AND tombstoned = 0;"
        ).fetchone()
        events = conn.execute("SELECT count(*) FROM events;").fetchone()[0]
        decisions = conn.execute("SELECT count(*) FROM events WHERE kind = 'rule_decision';").fetchone()[0]
        archive_jobs = conn.execute(
            "SELECT id, stream, day_utc, part, byte_length, row_count, sha256_hex, status, spool_path "
            "FROM archive_jobs ORDER BY id;"
        ).fetchall()
        return {
            "device_ids": device_ids,
            "capability_ids": capability_ids,
            "rules": rules,
            "instances": instances,
            "power_row": power_row,
            "power_target": power_id[0] if power_id else None,
            "events": events,
            "decisions": decisions,
            "archive_jobs": archive_jobs,
        }
    finally:
        conn.close()


def assert_credentials_separate(db_paths, manifest_path, log_paths):
    needle = CREDENTIAL_VALUE.encode("utf-8")
    for label, path in db_paths:
        data = Path(path).read_bytes()
        check(needle not in data, f"credential value absent from {label}")
    for label, path in [("backup manifest", manifest_path)] + [(f"{name} log", p) for name, p in log_paths]:
        if not Path(path).exists():
            continue
        data = Path(path).read_bytes()
        check(needle not in data, f"credential value absent from {label}")


def main():
    if not HOMED.exists():
        print(f"[FAIL] missing homed binary at {HOMED}; run zig build first", flush=True)
        return 1

    tmpdir = None
    processes = []
    try:
        tmpdir = Path(tempfile.mkdtemp(prefix="home-restore-drill-"))
        origin = prepare_origin(tmpdir / "origin")
        proc, log_handle = start_homed(origin, config_path=origin["config"], rules_path=origin["rules"])
        processes.append((proc, log_handle))
        conn = connect_ipc(proc, origin["sock"], origin["log"])
        rpc = Rpc(conn)
        wait_snapshot_ready(rpc)

        # Drive the hallway rule: motion true + low lux -> lamp on (confirmed).
        advance(origin, UTC_BASE + 1_000, motion=True, lux=10)
        wait_until(
            lambda: (db_scalar(origin["db"], "SELECT count(*) FROM events WHERE kind = 'rule_decision';") or 0) >= 1,
            20,
            "hallway rule decision event",
        )
        power_target_from_db = db_scalar(
            origin["db"],
            "SELECT lower(hex(id)) FROM capabilities WHERE endpoint = 'lamp-1' AND kind = 'power' AND tombstoned = 0;",
        )
        check(isinstance(power_target_from_db, str) and len(power_target_from_db) == 32,
              "lamp-1 power capability persisted", str(power_target_from_db))

        def power_observation_confirmed():
            snapshot = rpc.snapshot()
            matches = [item for item in snapshot["observations"] if item["target"] == power_target_from_db]
            if not matches:
                return None
            obs = matches[0]
            if obs.get("value") is True and obs.get("quality") == "confirmed":
                return obs
            return None

        wait_until(power_observation_confirmed, 20, "confirmed lamp on observation after rule action")
        wait_until(lambda: db_scalar(origin["db"],
                   "SELECT l.reported_bool FROM latest l JOIN capabilities c ON c.id = l.capability_id "
                   "WHERE c.endpoint = 'lamp-1' AND c.kind = 'power';") == 1,
                   20, "lamp power latest row persisted true")

        # Advance past the completed UTC day so the archive seals locally.
        advance(origin, UTC_BASE + DAY_MS + 2_000)
        wait_until(
            lambda: (db_scalar(origin["db"], "SELECT count(*) FROM archive_jobs WHERE status = 'sealed';") or 0) >= 1,
            20,
            "sealed local archive job",
        )
        def sealed_spool_files_present():
            conn = db_connect(origin["db"], readonly=True)
            try:
                rows = conn.execute(
                    "SELECT id FROM archive_jobs WHERE status = 'sealed';"
                ).fetchall()
            finally:
                conn.close()
            return bool(rows) and all((origin["spool"] / row[0]).is_file() for row in rows)

        wait_until(sealed_spool_files_present, 20, "sealed archive spool file present")
        origin_snapshot = rpc.snapshot()
        origin_fp = snapshot_fingerprint(origin_snapshot)
        origin_db_fp = db_fingerprint(origin["db"])
        check(origin_db_fp["power_row"] is not None and origin_db_fp["power_row"][0] == 1,
              "origin database records lamp power true", str(origin_db_fp["power_row"]))
        check(len(origin_db_fp["rules"]) >= 1 and origin_db_fp["rules"][0][0] == "hallway",
              "origin database persists the hallway rule", str(origin_db_fp["rules"]))
        check(len(origin_db_fp["archive_jobs"]) >= 1,
              "origin database records sealed archive jobs", str(origin_db_fp["archive_jobs"]))
        check(origin["secrets"].stat().st_mode & 0o077 == 0,
              "origin secret file is mode 0600", oct(stat.S_IMODE(origin["secrets"].stat().st_mode)))
        check(CREDENTIAL_VALUE.encode() not in origin["db"].read_bytes(),
              "SQLite stores no credential value before backup")

        conn.close()
        conn = None
        code = stop_homed(proc, log_handle)
        processes.remove((proc, log_handle))
        proc = None
        log_handle = None
        check(code == 0, "origin homed exits cleanly on SIGTERM", f"exit code {code}")
        check(integrity_ok(origin["db"]), "origin database passes integrity_check after clean stop")
        origin_db_fp = db_fingerprint(origin["db"])

        # ---- Backup phase ----
        backup_dir = tmpdir / "backup"
        manifest = backup_instance(origin, backup_dir)
        check(len(manifest["archive"]) >= 1, "backup manifest lists sealed archive files",
              str(manifest["archive"]))
        check(integrity_ok(backup_dir / "home.db"), "SQLite online backup passes integrity_check")
        backup_db_path = backup_dir / "home.db"
        check(CREDENTIAL_VALUE.encode() not in backup_db_path.read_bytes(),
              "backup database contains no credential value")
        backup_secrets = backup_dir / "secrets.json"
        check(stat.S_IMODE(backup_secrets.stat().st_mode) & 0o077 == 0,
              "secret backup file is mode 0600", oct(stat.S_IMODE(backup_secrets.stat().st_mode)))
        check(read_json(backup_secrets) == {"hue:clip_v2": CREDENTIAL_VALUE},
              "secret backup is separate from the database")

        # ---- Positive restore into a clean directory ----
        restored_base = tmpdir / "restored"
        manifest2, restored = restore_backup(
            backup_dir,
            restored_base,
            state_path=origin["state"],
            clock_path=origin["clock"],
        )
        check(manifest2 == manifest, "restore accepted the verified backup manifest")
        check(integrity_ok(restored["db"]), "restored database passes integrity_check")
        check(not restored["config"].exists() and not restored["rules"].exists(),
              "restore does not rely on source config or rules files")
        restored_before = db_fingerprint(restored["db"])
        check(restored_before["device_ids"] == origin_db_fp["device_ids"],
              "restored database preserves device identities")
        check(restored_before["capability_ids"] == origin_db_fp["capability_ids"],
              "restored database preserves capability identities")
        check(restored_before["rules"] == origin_db_fp["rules"],
              "restored database preserves persisted rules")
        check(restored_before["instances"] == origin_db_fp["instances"],
              "restored database preserves instance configuration and secret references")

        proc, log_handle = start_homed(restored)  # no --config and no --rules
        processes.append((proc, log_handle))
        conn = connect_ipc(proc, restored["sock"], restored["log"])
        rpc = Rpc(conn)
        restored_snapshot = wait_snapshot_ready(rpc)
        restored_fp = snapshot_fingerprint(restored_snapshot)
        wait_until(
            lambda: (lambda snap: any(
                item["target"] == origin_db_fp["power_target"]
                and item.get("value") is True
                and item.get("quality") == "confirmed"
                for item in snap["observations"]
            ))(rpc.snapshot()),
            20,
            "restored lamp power observation confirmed from device simulator",
        )
        restored_db_fp = db_fingerprint(restored["db"])
        check(restored_db_fp["device_ids"] == origin_db_fp["device_ids"],
              "homed boot keeps restored device identities")
        check(restored_db_fp["capability_ids"] == origin_db_fp["capability_ids"],
              "homed boot keeps restored capability identities")
        check(restored_fp["device_ids"] == origin_fp["device_ids"],
              "restored snapshot exposes the same devices", f"{restored_fp} vs {origin_fp}")
        check(restored_fp["descriptor_targets"] == origin_fp["descriptor_targets"],
              "restored snapshot exposes the same capabilities", f"{restored_fp} vs {origin_fp}")
        check(restored_db_fp["rules"] == origin_db_fp["rules"],
              "restored rules match after boot without --rules")
        check(restored_db_fp["power_row"] is not None and restored_db_fp["power_row"][0] == 1,
              "restored latest observation is lamp power true", str(restored_db_fp["power_row"]))
        check(restored_db_fp["events"] == origin_db_fp["events"],
              "restored event history count matches source",
              f"{restored_db_fp['events']} vs {origin_db_fp['events']}")

        # Stored-cause explanation over the restored database.
        explain = subprocess.run(
            [str(HOMED), "explain", "--db", str(restored["db"]), "--rule", "hallway"],
            cwd=str(REPO),
            env=clean_env(),
            text=True,
            capture_output=True,
            timeout=30,
        )
        check(explain.returncode == 0, "homed explain works on restored database", explain.stderr[-1000:])
        check("rule=hallway" in explain.stdout and "event=" in explain.stdout,
              "restored database explains stored rule actions and causes", explain.stdout[-2000:])

        # Restored archive jobs keep their digests and are not marked missing.
        check(restored_db_fp["archive_jobs"] != [], "restored database has archive jobs")
        restored_jobs = {row[0]: row for row in restored_db_fp["archive_jobs"]}
        origin_jobs = {row[0]: row for row in origin_db_fp["archive_jobs"]}
        check(sorted(restored_jobs) == sorted(origin_jobs),
              "restored database preserves archive job IDs")
        for job_id, row in restored_jobs.items():
            _id, _stream, _day, _part, byte_length, _rows, digest, status, spool_path = row
            spool_file = Path(spool_path)
            check(status != "missing_file", f"archive job {job_id} is not marked missing_file",
                  str(row))
            check(str(spool_file).startswith(str(restored["spool"])),
                  f"archive job {job_id} relocated into the restored spool", spool_path)
            check(spool_file.is_file(), f"archive job {job_id} spool file exists after boot",
                  spool_path)
            check(sha256_file(spool_file) == digest and spool_file.stat().st_size == byte_length,
                  f"archive job {job_id} digest and byte length preserved after relocate")
            check(row[8] != origin_jobs[job_id][8],
                  f"archive job {job_id} records the new spool path",
                  f"{row[8]} vs {origin_jobs[job_id][8]}")

        assert_credentials_separate(
            [
                ("origin database", origin["db"]),
                ("backup database", backup_dir / "home.db"),
                ("restored database", restored["db"]),
            ],
            backup_dir / "manifest.json",
            [("origin", origin["log"]), ("restored", restored["log"])],
        )
        check(restored["secrets"].stat().st_mode & 0o077 == 0,
              "restored secret file is mode 0600", oct(stat.S_IMODE(restored["secrets"].stat().st_mode)))
        check(read_json(restored["secrets"]) == {"hue:clip_v2": CREDENTIAL_VALUE},
              "restored secret file supplies the credential separately from SQLite")
        check(b"hue:clip_v2" in restored["db"].read_bytes(),
              "database retains only the scoped secret reference")

        conn.close()
        conn = None
        code = stop_homed(proc, log_handle)
        processes.remove((proc, log_handle))
        proc = None
        log_handle = None
        check(code == 0, "restored homed exits cleanly on SIGTERM", f"exit code {code}")

        # ---- Negative / honest-failure cases ----
        def expect_restore_error(function, label):
            try:
                function()
            except RestoreError as exc:
                check(True, label, str(exc))
                return
            except Exception as exc:  # pragma: no cover - diagnostic
                raise DrillFailure(f"{label}: unexpected exception {exc!r}") from exc
            raise DrillFailure(f"{label}: restore unexpectedly succeeded")

        expect_restore_error(
            lambda: verify_backup(tmpdir / "does-not-exist"),
            "missing backup directory is rejected",
        )

        missing_manifest = tmpdir / "backup-no-manifest"
        shutil.copytree(backup_dir, missing_manifest)
        (missing_manifest / "manifest.json").unlink()
        expect_restore_error(
            lambda: verify_backup(missing_manifest),
            "missing backup manifest is rejected",
        )

        corrupt_db = tmpdir / "backup-corrupt-db"
        shutil.copytree(backup_dir, corrupt_db)
        db_file = corrupt_db / "home.db"
        data = bytearray(db_file.read_bytes())
        data[len(data) // 2] ^= 0xFF
        db_file.write_bytes(bytes(data))
        expect_restore_error(
            lambda: verify_backup(corrupt_db),
            "corrupted database digest is rejected",
        )

        # Corrupt the database and also rewrite the manifest digest so SQLite
        # itself observes the garbage: restore must still fail honestly.
        garbage = b"not a sqlite database\n" * 64
        db_file.write_bytes(garbage)
        manifest_broken = read_json(corrupt_db / "manifest.json")
        manifest_broken["db"]["sha256"] = hashlib.sha256(garbage).hexdigest()
        manifest_broken["db"]["size"] = len(garbage)
        atomic_write_json(corrupt_db / "manifest.json", manifest_broken)
        expect_restore_error(
            lambda: verify_backup(corrupt_db),
            "structurally corrupt database is rejected by SQLite integrity check",
        )

        missing_arch = tmpdir / "backup-missing-archive"
        shutil.copytree(backup_dir, missing_arch)
        first_archive = read_json(backup_dir / "manifest.json")["archive"][0]
        (missing_arch / first_archive["file"]).unlink()
        expect_restore_error(
            lambda: verify_backup(missing_arch),
            "missing archived spool file is rejected",
        )

        corrupt_arch = tmpdir / "backup-corrupt-archive"
        shutil.copytree(backup_dir, corrupt_arch)
        arch_path = corrupt_arch / first_archive["file"]
        arch_path.write_bytes(arch_path.read_bytes() + b"tampered\n")
        expect_restore_error(
            lambda: verify_backup(corrupt_arch),
            "corrupted archived spool file is rejected",
        )

        # Homed itself must fail on a corrupt database instead of silently
        # initializing a fresh one.
        bad_root = tmpdir / "corrupt-start"
        bad_root.mkdir()
        bad_db = bad_root / "home.db"
        bad_db.write_bytes(garbage)
        bad_state = bad_root / "sim-state.json"
        bad_state.write_text(json.dumps(initial_sim_state()), encoding="utf-8")
        bad_sock_dir = bad_root / "run"
        bad_sock_dir.mkdir()
        result = subprocess.run(
            [
                str(HOMED),
                "--socket-dir", str(bad_sock_dir),
                "--db", str(bad_db),
                "--simulator-state", str(bad_state),
                "--refresh-ms", "1000",
            ],
            cwd=str(REPO),
            env=clean_env(),
            text=True,
            capture_output=True,
            timeout=10,
        )
        check(result.returncode != 0,
              "homed exits nonzero on a corrupt database",
              f"code={result.returncode} stdout={result.stdout[-500:]} stderr={result.stderr[-500:]}")
        check(not (bad_sock_dir / "local.sock").exists(),
              "homed does not expose an IPC socket when the database is corrupt")
        check(bad_db.read_bytes() == garbage,
              "homed does not silently overwrite or recreate a corrupt database")

        print("[PASS] restore drill completed", flush=True)
        return 0
    except Exception as exc:
        print(f"[FAIL] restore drill failed: {exc}", flush=True)
        return 1
    finally:
        for proc, log_handle in processes:
            try:
                stop_homed(proc, log_handle)
            except Exception:
                pass
        if tmpdir is not None:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

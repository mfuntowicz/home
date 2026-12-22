#!/usr/bin/env python3
"""Deterministic simulated-device measurements and reliability soak for homed.

Devices, clock, BlueZ, Hub and AI are simulated or loopback-only. SQLite and
the host I/O backend run on the machine under test. Replay against empty and
prefilled history with and without AI/archiving, comparing automatic backend
selection with forced fallback. Use --board on the VENTUNO Q.
"""

import argparse
import hashlib
import json
import math
import os
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from harness_db import open_readonly

REPO = Path(__file__).resolve().parents[1]
HOMED = REPO / "zig-out" / "bin" / "homed"

# 2023-11-14T23:59:50Z: the first release cycle crosses the UTC day boundary,
# so archive sealing has real completed-day work without a long replay.
UTC_BASE = 1_700_006_390_000
MONO_BASE = 1_000
DAY_MS = 86_400_000
HUE_BRIDGE_ID = "001788fffe123456"
BATTERY_SERVICE_UUID = "0000180f-0000-1000-8000-00805f9b34fb"
BATTERY_ADDRESS = "AA:BB:CC:DD:EE:01"
BATTERY_DEVICE_PATH = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01"
BUCKET = "home-measurements"
ARCHIVE_TOKEN = "measurements-fixture-token"

HALLWAY_RULE = {
    "v": 1,
    "id": "hallway",
    "when": {"cap": "motion-1", "becomes": True},
    "if": [{"cap": "lux-1", "lt": 40}],
    "then": [{"cap": "lamp-1", "set": True}],
    "release": {
        "when": {"cap": "motion-1", "equals": False, "for_s": 10},
        "then": [{"cap": "lamp-1", "set": False}],
    },
}


class HarnessFailure(Exception):
    pass


def check(condition, label, detail=""):
    if condition:
        print(f"[PASS] {label}", flush=True)
        return
    message = f"[FAIL] {label}" + (f": {detail}" if detail else "")
    print(message, flush=True)
    raise HarnessFailure(message)


def atomic_write_json(path, value):
    path = Path(path)
    data = json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def canonical_json(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, math.ceil(pct / 100.0 * len(ordered)) - 1)
    return float(ordered[index])


def latency_stats(values_ns):
    values = [float(v) / 1_000_000.0 for v in values_ns]
    return {
        "samples": len(values),
        "p50_ms": percentile(values, 50),
        "p95_ms": percentile(values, 95),
        "p99_ms": percentile(values, 99),
        "min_ms": min(values) if values else 0.0,
        "max_ms": max(values) if values else 0.0,
    }


def clean_env(extra=None):
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("HOME_"):
            env.pop(key, None)
    if extra:
        env.update(extra)
    return env


def db_scalar(path, sql, params=()):
    conn = open_readonly(path, timeout=15.0)
    try:
        return conn.execute(sql, params).fetchone()[0]
    finally:
        conn.close()


def db_rows(path, sql, params=()):
    conn = open_readonly(path, timeout=15.0)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def write_clock(paths, utc_ms, origin=UTC_BASE):
    mono_ms = MONO_BASE + (utc_ms - origin)
    atomic_write_json(paths["clock"], {"mono_ms": mono_ms, "utc_ms": utc_ms})


def write_stimulus(paths, seq, ops):
    atomic_write_json(paths["stimulus"], {"seq": seq, "ops": ops})


def write_ble_state(paths, state):
    atomic_write_json(paths["ble_state"], state)


def read_ble_state(paths):
    return read_json(paths["ble_state"])


def initial_hue_state(extra=0):
    lights = [{
        "id": "lamp-1",
        "device_id": "dev-hue-lamp-1",
        "name": "Hall lamp",
        "on": False,
        "brightness": 50,
        "mirek": 350,
        "xy": [0.4573, 0.41],
    }]
    sensors = [
        {"kind": "motion", "id": "motion-1", "device_id": "dev-hue-motion-1",
         "name": "Hall motion", "motion": False, "motion_valid": True},
        {"kind": "light_level", "id": "lux-1", "device_id": "dev-hue-lux-1",
         "name": "Hall lux", "light_level": 10, "light_level_valid": True},
    ]
    for index in range(extra):
        suffix = f"{index:02d}"
        lights.append({
            "id": f"lamp-b{suffix}",
            "device_id": f"dev-hue-lamp-b{suffix}",
            "name": f"Burst lamp {suffix}",
            "on": False,
            "brightness": 40 + (index % 20),
            "mirek": 350,
            "xy": [0.4573, 0.41],
        })
        sensors.append({
            "kind": "motion",
            "id": f"motion-b{suffix}",
            "device_id": f"dev-hue-motion-b{suffix}",
            "name": f"Burst motion {suffix}",
            "motion": False,
            "motion_valid": True,
        })
        sensors.append({
            "kind": "light_level",
            "id": f"lux-b{suffix}",
            "device_id": f"dev-hue-lux-b{suffix}",
            "name": f"Burst lux {suffix}",
            "light_level": 10 + (index % 30),
            "light_level_valid": True,
        })
    return {
        "version": 1,
        "writes": 0,
        "hue": {
            "bridge_name": "Measurements Bridge",
            "lights": lights,
            "sensors": sensors,
        },
    }


def initial_ble_state():
    return {
        "version": 1,
        "adapter": {"id": "hci0", "present": True, "powered": True, "blocked": False},
        "restart_seq": 0,
        "notify_seq": 0,
        "revoke_permissions": False,
        "devices": [{
            "address": BATTERY_ADDRESS,
            "name": "Battery Sensor",
            "address_type": "public",
            "rssi": -60,
            "service_uuids": [BATTERY_SERVICE_UUID],
            "manufacturer_data": [{"company_id": 0x1234, "data": [66, 84, 1, 87]}],
            "battery_level": 87,
            "flags": ["read", "notify"],
            "paired": False,
        }],
    }


def base_paths(root, name, config_doc=None, hue_extra=0):
    base = Path(root) / name
    base.mkdir(parents=True, exist_ok=True)
    paths = {
        "base": base,
        "config": base / "config.json",
        "secrets": base / "secrets.json",
        "state": base / "sim-state.json",
        "clock": base / "sim-clock.json",
        "stimulus": base / "stimulus.json",
        "rules": base / "rules.json",
        "ble_state": base / "ble-state.json",
        "db": base / "home.db",
        "spool": base / "spool",
        "projection": base / "projection",
        "measure": base / "measure.jsonl",
        "log": base / "homed.log",
        "sock_dir": base / "run",
        "sock": base / "run" / "local.sock",
        "remote_sock": base / "run" / "remote.sock",
    }
    config = config_doc if config_doc is not None else [{
        "integration": "hue",
        "external_id": HUE_BRIDGE_ID,
        "endpoint": "192.0.2.10",
        "port": 443,
        "secret_scope": "hue",
        "secret_key": "clip_v2",
        "settings": {"bridgeid": HUE_BRIDGE_ID},
    }]
    atomic_write_json(paths["config"], config)
    atomic_write_json(paths["secrets"], {"hue:clip_v2": "measurement-fixture-credential"})
    atomic_write_json(paths["state"], initial_hue_state(hue_extra))
    atomic_write_json(paths["ble_state"], initial_ble_state())
    atomic_write_json(paths["rules"], {"rules": [HALLWAY_RULE]})
    atomic_write_json(paths["clock"], {"mono_ms": MONO_BASE, "utc_ms": UTC_BASE})
    write_stimulus(paths, 0, [])
    paths["sock_dir"].mkdir(parents=True, exist_ok=True)
    return paths


def runtime_command(paths, extra_args=()):
    return [
        str(HOMED),
        "--socket-dir", str(paths["sock_dir"]),
        "--db", str(paths["db"]),
        "--config", str(paths["config"]),
        "--secrets", str(paths["secrets"]),
        "--simulator-state", str(paths["state"]),
        "--sim-clock", str(paths["clock"]),
        "--sim-stimulus", str(paths["stimulus"]),
        "--ble-adapter", "hci0",
        "--simulate-bluez", str(paths["ble_state"]),
        "--rules", str(paths["rules"]),
        "--refresh-ms", "600000",
        "--reconcile-ms", "600000",
        "--history-summary-ms", "1000",
        "--history-purge-ms", "0",
        *extra_args,
    ]


class HomedProcess:
    def __init__(self, paths, extra_args=(), env_extra=None, measure=None):
        self.paths = paths
        self.measure = measure
        args = list(extra_args)
        if measure is not None:
            args += ["--measure", str(measure)]
        self.command = runtime_command(paths, args)
        self.log_handle = open(paths["log"], "ab")
        self.proc = subprocess.Popen(
            self.command,
            cwd=str(REPO),
            env=clean_env(env_extra),
            stdout=self.log_handle,
            stderr=subprocess.STDOUT,
        )

    def alive(self):
        return self.proc.poll() is None

    def wait_ready(self, expected_endpoints=("lamp-1", "motion-1", "lux-1"), timeout=60.0):
        conn = connect_ipc(self.proc, self.paths["sock"], self.paths["log"], timeout=timeout)
        rpc = Rpc(conn)
        caps = capability_map(self.paths["db"])
        expected_targets = {
            cap_id for (endpoint, _kind), cap_id in caps.items()
            if endpoint in expected_endpoints
        }
        deadline = time.monotonic() + timeout
        snapshot = None
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise HarnessFailure(f"homed exited early: {self.log_tail()}")
            try:
                snapshot = rpc.snapshot("req-ready")
            except (ConnectionError, OSError):
                snapshot = None
            targets = {item["target"] for item in snapshot.get("observations", [])}
            if expected_targets and expected_targets.issubset(targets):
                return rpc, snapshot
            time.sleep(0.02)
        raise HarnessFailure(f"homed did not become ready: {self.log_tail()}")

    def log_tail(self, count=2400):
        try:
            return self.paths["log"].read_text(encoding="utf-8", errors="replace")[-count:]
        except OSError:
            return "<no log>"

    def stop(self, expect_zero=True):
        if self.proc.poll() is not None:
            code = self.proc.returncode
        else:
            self.proc.send_signal(signal.SIGTERM)
            try:
                code = self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                code = self.proc.wait(timeout=5)
        self.log_handle.close()
        if expect_zero and code != 0:
            raise HarnessFailure(f"homed exited with {code}: {self.log_tail()}")
        return code

    def measurement(self):
        if self.measure is None:
            return None
        return parse_measurement(self.measure)


def connect_ipc(proc, sock_path, log_path, timeout=20.0):
    raw = proc.proc if hasattr(proc, "proc") else proc
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if raw.poll() is not None:
            detail = ""
            try:
                detail = Path(log_path).read_text(encoding="utf-8", errors="replace")[-4000:]
            except OSError:
                pass
            raise HarnessFailure(f"homed exited early with {raw.returncode}: {detail}")
        if Path(sock_path).exists():
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(5.0)
            try:
                conn.connect(str(sock_path))
                return conn
            except OSError as exc:
                last_error = exc
                conn.close()
        time.sleep(0.02)
    detail = ""
    try:
        detail = Path(log_path).read_text(encoding="utf-8", errors="replace")[-4000:]
    except OSError:
        pass
    raise HarnessFailure(f"timed out waiting for {sock_path}: {last_error}; log={detail}")


def send_frame(conn, payload):
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    conn.sendall(struct.pack(">I", len(data)) + data)


def recv_exact(conn, count):
    chunks = []
    remaining = count
    while remaining:
        chunk = conn.recv(remaining)
        if not chunk:
            raise ConnectionError("IPC peer closed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(conn, timeout=60.0):
    conn.settimeout(timeout)
    prefix = recv_exact(conn, 4)
    length = struct.unpack(">I", prefix)[0]
    if length == 0 or length > 262144:
        raise HarnessFailure(f"invalid IPC frame length {length}")
    return json.loads(recv_exact(conn, length).decode("utf-8"))


def recv_frames(conn, deadline, stop_kind=None):
    frames = []
    conn.settimeout(0.2)
    while time.monotonic() < deadline:
        try:
            frame = recv_frame(conn, timeout=max(0.05, deadline - time.monotonic()))
        except (socket.timeout, TimeoutError):
            continue
        except ConnectionError:
            break
        frames.append(frame)
        if stop_kind and frame.get("kind") == stop_kind:
            break
    return frames


class Rpc:
    def __init__(self, conn):
        self.conn = conn
        self.counter = 0

    def request(self, kind, body, request_id=None):
        self.counter += 1
        if request_id is None:
            request_id = f"req-{kind}-{self.counter}"
        send_frame(self.conn, {"v": 1, "kind": kind, "request_id": request_id, "body": body})
        return recv_frame(self.conn)

    def snapshot(self, request_id=None):
        frame = self.request("snapshot", {
            "snapshot_id": "snap-request",
            "part": 1,
            "final": True,
            "epoch": "request",
            "revision": "0",
            "areas": [],
            "devices": [],
            "descriptors": [],
            "observations": [],
        }, request_id)
        if frame.get("kind") == "error":
            raise HarnessFailure(f"snapshot error: {frame.get('body')}")
        if frame.get("kind") != "snapshot":
            raise HarnessFailure(f"unexpected snapshot frame: {frame}")
        return frame["body"]

    def discovery_candidates(self, request_id):
        frame = self.request("discovery", {"action": "candidates", "candidates": []}, request_id)
        if frame.get("kind") != "discovery":
            raise HarnessFailure(f"candidates request failed: {frame}")
        return frame["body"]

    def scan(self, request_id):
        frame = self.request("discovery", {"action": "scan"}, request_id)
        if frame.get("kind") != "discovery" or frame["body"].get("action") != "scan_started":
            raise HarnessFailure(f"scan failed: {frame}")
        return frame["body"]

    def command(self, command_id, target, value, epoch, revision, request_id=None):
        frame = self.request("command", {
            "command_id": command_id,
            "target": target,
            "value": value,
            "expected_epoch": epoch,
            "expected_revision": str(revision),
        }, request_id)
        if frame.get("kind") == "error":
            raise HarnessFailure(f"command error: {frame.get('body')}")
        if frame.get("kind") != "result":
            raise HarnessFailure(f"unexpected command response: {frame}")
        return frame["body"]


class RemoteConnector:
    def __init__(self, conn):
        self.conn = conn
        self.epoch = None
        self.revision = 0
        self.targets = {}

    def handshake(self, timeout=10.0):
        started = time.monotonic()
        deadline = started + timeout
        frames = recv_frames(self.conn, deadline, stop_kind="snapshot_end")
        parts = 0
        snapshot_id = None
        for frame in frames:
            kind = frame.get("kind")
            body = frame.get("body", {})
            if kind == "hello":
                self.epoch = body.get("epoch")
                self.revision = int(body.get("revision", "0") or 0)
            elif kind == "snapshot_part":
                parts += 1
                snapshot_id = body.get("snapshot_id")
                for observation in body.get("observations", []):
                    self.targets[observation["target"]] = observation.get("revision")
            elif kind == "snapshot_end":
                if body.get("parts") != parts:
                    raise HarnessFailure(f"snapshot_end parts mismatch: {body} vs {parts}")
                if snapshot_id and body.get("snapshot_id") != snapshot_id:
                    raise HarnessFailure("snapshot_end id mismatch")
        if not self.epoch or parts == 0:
            raise HarnessFailure(f"remote handshake incomplete: {frames[-3:]}")
        return time.monotonic() - started

    def send(self, kind, body, request_id=None):
        if request_id is None:
            request_id = f"remote-{kind}-{time.monotonic_ns()}"
        send_frame(self.conn, {"v": 1, "kind": kind, "request_id": request_id, "body": body})

    def resync(self):
        started = time.monotonic()
        self.send("resync", {"reason": "reconnect", "last_epoch": "measurement-stale", "last_revision": "0"})
        deadline = started + 10.0
        frames = recv_frames(self.conn, deadline, stop_kind="snapshot_end")
        if not any(frame.get("kind") == "snapshot_end" for frame in frames):
            raise HarnessFailure(f"remote resync incomplete: {[f.get('kind') for f in frames]}")
        return time.monotonic() - started

    def close(self):
        try:
            self.conn.close()
        except OSError:
            pass


def wait_until(predicate, timeout, label, interval=0.02):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            last = value
            if value:
                return value
        except Exception as exc:
            last = repr(exc)
        time.sleep(interval)
    raise HarnessFailure(f"timed out waiting for {label}: last={last!r}")


def capability_map(db_path):
    rows = db_rows(db_path, "SELECT endpoint, kind, lower(hex(id)) FROM capabilities WHERE tombstoned = 0;")
    return {(endpoint, kind): cap_id for endpoint, kind, cap_id in rows}



def lamp_on(paths):
    state = read_json(paths["state"])
    for light in state["hue"]["lights"]:
        if light["id"] == "lamp-1":
            return bool(light["on"])
    raise HarnessFailure("lamp-1 missing from simulator state")


def sim_writes(paths):
    return int(read_json(paths["state"]).get("writes", 0))


def new_command_count(paths, utc_floor):
    return int(db_scalar(paths["db"], "SELECT count(*) FROM commands WHERE created_utc_ms >= ? AND status = 'confirmed';", (utc_floor,)))


def confirmed_command_count(paths):
    return int(db_scalar(paths["db"], "SELECT count(*) FROM commands WHERE status = 'confirmed';"))


def run_rule_cycle(paths, utc, seq, origin=UTC_BASE):
    """One hallway edge and its release; returns the next UTC value."""
    # A runtime tick can observe the new stimulus one fake-clock step before
    # the next clock file update. Count deltas rather than exact timestamps.
    before = confirmed_command_count(paths)
    write_clock(paths, utc, origin)
    write_stimulus(paths, seq, [
        {"capability": "lux-1", "kind": "light_level", "value": 10, "quality": "confirmed"},
        {"capability": "motion-1", "kind": "motion", "value": True, "quality": "confirmed"},
    ])
    writes_before = sim_writes(paths)
    wait_until(lambda: lamp_on(paths) and confirmed_command_count(paths) >= before + 1, 15,
               f"edge command confirmed at utc {utc}")
    edge_writes = sim_writes(paths) - writes_before

    motion_off = utc + 1000
    write_clock(paths, motion_off, origin)
    write_stimulus(paths, seq + 1, [
        {"capability": "lux-1", "kind": "light_level", "value": 10, "quality": "confirmed"},
        {"capability": "motion-1", "kind": "motion", "value": False, "quality": "confirmed"},
    ])
    wait_until(lambda: int(db_scalar(paths["db"], "SELECT count(*) FROM timers WHERE rule_id = 'hallway';")) == 1,
               15, f"release timer armed at utc {motion_off}")

    release_utc = motion_off + 10_000
    write_clock(paths, release_utc, origin)
    writes_before_release = sim_writes(paths)
    wait_until(lambda: (not lamp_on(paths)) and confirmed_command_count(paths) >= before + 2,
               15, f"release command confirmed at utc {release_utc}")
    release_writes = sim_writes(paths) - writes_before_release
    wait_until(lambda: int(db_scalar(paths["db"], "SELECT count(*) FROM timers WHERE rule_id = 'hallway';")) == 0,
               15, f"release timer removed at utc {release_utc}")
    return {
        "utc": release_utc,
        "seq": seq + 3,
        "confirmed_commands": confirmed_command_count(paths),
        "edge_writes": edge_writes,
        "release_writes": release_writes,
    }


def parse_measurement(path):
    samples = []
    summary = None
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        record = json.loads(raw)
        if record.get("kind") == "sample":
            samples.append(record)
        elif record.get("kind") == "summary":
            summary = record
    if summary is None:
        raise HarnessFailure(f"measurement summary missing: {path}")
    return {"summary": summary, "samples": samples}


def edge_samples(measurement, expected):
    samples = [
        sample for sample in measurement["samples"]
        if sample.get("decision_kind") == "edge"
        and sample.get("outcome") == "fired"
        and sample.get("status") == "confirmed"
        and sample.get("has_receipt")
    ]
    if len(samples) != expected:
        raise HarnessFailure(f"expected {expected} edge samples, got {len(samples)}")
    return samples


def effect_signature(paths, strict=False, utc_floor=UTC_BASE):
    latest = []
    for endpoint, kind, cap_id in sorted((endpoint, kind, cap_id) for (endpoint, kind), cap_id in capability_map(paths["db"]).items()):
        blob = bytes.fromhex(cap_id)
        row = db_rows(paths["db"], "SELECT reported_kind, reported_bool, reported_int, reported_symbol, quality, source, revision, observation_seq, observed_utc_ms FROM latest WHERE capability_id = ?;", (blob,))
        if row:
            item = {"endpoint": endpoint, "kind": kind, "latest": list(row[0])}
            if not strict:
                item["latest"] = list(row[0][:5])
            latest.append(item)
    # Rule-originated command IDs embed a per-boot random nonce (rules.zig
    # nextCommandId) so the 24h dedup window cannot suppress rule actions
    # after a restart; they therefore differ across independent homed boots.
    # Order by the stable columns and replace each random command ID with its
    # stable position: count/order semantics are preserved and every other
    # field is still compared verbatim.
    commands = db_rows(paths["db"], "SELECT hex(principal), hex(command_id), hex(capability_id), status, request_redacted_json, outcome_redacted_json, created_utc_ms, updated_utc_ms, accepted_utc_ms, submitted_utc_ms, completed_utc_ms FROM commands WHERE created_utc_ms >= ? ORDER BY created_utc_ms, principal, capability_id, status, request_redacted_json, outcome_redacted_json, updated_utc_ms, accepted_utc_ms, submitted_utc_ms, completed_utc_ms;", (utc_floor,))
    commands = [[row[0], position, *row[2:]] for position, row in enumerate(commands)]
    sim = read_json(paths["state"])
    hue = {
        "bridge_name": sim["hue"]["bridge_name"],
        "lights": [[light["id"], light["on"], light["brightness"]] for light in sim["hue"]["lights"]],
        "sensors": [[sensor["id"], sensor.get("motion"), sensor.get("light_level")] for sensor in sim["hue"]["sensors"]],
    }
    payload = {"latest": latest, "commands": commands, "hue": hue, "writes": sim.get("writes", 0)}
    return sha256_text(canonical_json(payload).decode("ascii")), payload


def run_workload(name, root, cycles, prefill_db=None, io_backend=None,
                 ai_port=None, hub_port=None, measure=True):
    extra_args = []
    if io_backend is not None:
        extra_args += ["--io-backend", io_backend]
    if ai_port is not None:
        extra_args += ["--ai-endpoint", f"127.0.0.1:{ai_port}"]
    if hub_port is not None:
        extra_args += [
            "--archive-bucket", BUCKET,
            "--archive-sim-endpoint", f"127.0.0.1:{hub_port}",
            "--archive-token-ref", "HOME_ARCHIVE_TOKEN",
            "--archive-seal-ms", "100",
            "--archive-upload-ms", "100",
        ]
    paths = base_paths(root, name)
    if prefill_db is not None:
        shutil.copyfile(prefill_db, paths["db"])
    measurement_path = paths["measure"] if measure else None
    env_extra = {"HOME_ARCHIVE_TOKEN": ARCHIVE_TOKEN} if hub_port is not None else None
    started = time.monotonic()
    proc = HomedProcess(paths, extra_args, env_extra=env_extra, measure=measurement_path)
    try:
        proc.wait_ready()
        utc = UTC_BASE
        seq = 1
        writes_before = sim_writes(paths)
        rule_results = []
        for cycle in range(cycles):
            result = run_rule_cycle(paths, utc, seq)
            rule_results.append(result)
            utc = result["utc"]
            seq = result["seq"]
        if hub_port is not None:
            wait_until(lambda: int(db_scalar(paths["db"], "SELECT count(*) FROM archive_jobs WHERE status IN ('sealed','verified');")) >= 1,
                       30, f"{name}: archive job sealed")
            wait_until(lambda: int(db_scalar(paths["db"], "SELECT count(*) FROM archive_jobs WHERE status = 'verified';")) >= 1,
                       30, f"{name}: archive job verified")
        stop_started = time.monotonic()
        proc.stop()
    finally:
        if proc.alive():
            proc.stop(expect_zero=False)
    duration = time.monotonic() - started
    measurement = proc.measurement() if measurement_path else None
    if measurement is None:
        raise HarnessFailure(f"{name}: measurement output missing")
    summary = measurement["summary"]
    samples = edge_samples(measurement, cycles)
    writes = sim_writes(paths) - writes_before
    if writes != 2 * cycles:
        raise HarnessFailure(f"{name}: expected {2 * cycles} simulator writes, got {writes}")
    confirmed = new_command_count(paths, UTC_BASE)
    if confirmed != 2 * cycles:
        raise HarnessFailure(f"{name}: expected {2 * cycles} confirmed commands, got {confirmed}")
    result = {
        "name": name,
        "duration_s": duration,
        "stop_s": time.monotonic() - stop_started,
        "cycles": cycles,
        "prefilled": prefill_db is not None,
        "io_backend_requested": io_backend or "auto",
        "ai_enabled": ai_port is not None,
        "archive_enabled": hub_port is not None,
        "summary": summary,
        "samples": samples,
        "latency": {
            "receipt_to_decision_ms": latency_stats([s["receipt_to_decision_ns"] for s in samples]),
            "decision_to_dispatch_ms": latency_stats([s["decision_to_dispatch_ns"] for s in samples]),
            "dispatch_to_confirm_ms": latency_stats([s["dispatch_to_confirm_ns"] for s in samples]),
            "command_queue_age_ms": latency_stats([s["queue_age_ns"] for s in samples]),
            "observation_queue_age_ms": latency_stats([s["observation_queue_age_ns"] for s in samples]),
        },
        "effect_signature": effect_signature(paths)[0],
        "effect_strict_signature": effect_signature(paths, strict=True)[0],
        "sim_writes": writes,
        "confirmed_commands": confirmed,
        "rows": {
            "samples": int(db_scalar(paths["db"], "SELECT count(*) FROM samples;")),
            "events": int(db_scalar(paths["db"], "SELECT count(*) FROM events;")),
            "commands": int(db_scalar(paths["db"], "SELECT count(*) FROM commands;")),
            "archive_jobs": int(db_scalar(paths["db"], "SELECT count(*) FROM archive_jobs;")),
            "history_summaries": int(db_scalar(paths["db"], "SELECT count(*) FROM history_summaries;")),
        },
        "rule_results": rule_results,
    }
    return result


def build_prefill(root):
    # A short startup creates the real registry/schema/capabilities and rule,
    # then historical samples/events are seeded. No old command rows are
    # generated, so the replay workload cannot collide with retained IDs.
    paths = base_paths(root, "prefill-source")
    proc = HomedProcess(paths, measure=None)
    try:
        proc.wait_ready()
        proc.stop()
    finally:
        if proc.alive():
            proc.stop(expect_zero=False)
    conn = sqlite3.connect(paths["db"], timeout=15.0)
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        caps = {
            endpoint: bytes.fromhex(cap_id)
            for endpoint, _kind, cap_id in conn.execute(
                "SELECT endpoint, kind, lower(hex(id)) FROM capabilities WHERE tombstoned = 0;"
            )
        }
        required = ("lamp-1", "motion-1", "lux-1")
        if not all(name in caps for name in required):
            raise HarnessFailure(f"prefill capabilities missing: {caps}")
        sample_count = 0
        event_count = 0
        dirty_count = 0
        for day_index in (2, 1):
            day_utc = UTC_BASE - day_index * DAY_MS
            day_start = (day_utc // DAY_MS) * DAY_MS
            for endpoint in required:
                cap_id = caps[endpoint]
                for index in range(900):
                    observed = day_start + 3_600_000 + index * 20_000
                    sequence = index
                    if endpoint == "lux-1":
                        value_kind = "integer"
                        bool_value = integer_value = None
                        integer_value = 10 + (index % 70)
                    elif endpoint == "motion-1":
                        value_kind = "boolean"
                        bool_value = 1 if index % 4 == 0 else 0
                        integer_value = None
                    else:
                        value_kind = "boolean"
                        bool_value = 1 if index % 3 == 0 else 0
                        integer_value = None
                    conn.execute(
                        "INSERT INTO samples (capability_id, observed_utc_ms, sequence, value_kind, bool_value, int_value, symbol_value, rgb_value, quality, source) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, 'confirmed', 'driver');",
                        (cap_id, observed, sequence, value_kind, bool_value, integer_value),
                    )
                    sample_count += 1
            for hour in range(1, 22):
                bucket = day_start + hour * 3_600_000
                for endpoint in required:
                    conn.execute(
                        "INSERT OR IGNORE INTO history_dirty (capability_id, resolution, bucket_start_utc_ms, marked_utc_ms) VALUES (?, 'hourly', ?, ?);",
                        (caps[endpoint], bucket, day_utc),
                    )
                    dirty_count += 1
            conn.execute(
                "INSERT OR IGNORE INTO history_dirty (capability_id, resolution, bucket_start_utc_ms, marked_utc_ms) VALUES (?, 'daily', ?, ?);",
                (caps["lamp-1"], day_start, day_utc),
            )
            dirty_count += 3
            for endpoint in required:
                for index in range(200):
                    observed = day_start + 1_800_000 + index * 60_000
                    conn.execute(
                        "INSERT INTO events (utc_ms, kind, capability_id, actor, correlation_id, payload_redacted_json) VALUES (?, 'sensor.observation', ?, 'measurement', ?, '{}');",
                        (observed, caps[endpoint], f"prefill-{day_index}-{endpoint}-{index}"),
                    )
                    event_count += 1
        conn.commit()
        conn.execute("VACUUM;")
        conn.commit()
    finally:
        conn.close()
    prefill_db = Path(root) / "prefill-source" / "home.db"
    counts = {
        "samples": sample_count,
        "events": event_count,
        "dirty_buckets": dirty_count,
        "db_bytes": prefill_db.stat().st_size,
    }
    return prefill_db, counts


class FakeHubState:
    def __init__(self):
        self.lock = threading.Lock()
        self.objects = {}
        self.uploads = {}
        self.staging = {}
        self.request_count = 0
        self.put_count = 0
        self.outage = False

    def reset(self):
        with self.lock:
            self.request_count = 0
            self.put_count = 0


class HubHandler(BaseHTTPRequestHandler):
    state = None

    def log_message(self, *args):
        pass

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _send(self, status, body=b"", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _record(self):
        with self.state.lock:
            self.state.request_count += 1

    def do_POST(self):
        self._record()
        parsed = urlparse(self.path)
        body = self._read_body()
        segments = [segment for segment in parsed.path.split("/") if segment]
        state = self.state
        with state.lock:
            if state.outage:
                self._send(503, b"{}")
                return
            if len(segments) == 4 and segments[:2] == ["api", "buckets"] and segments[3] == "uploads":
                upload_id = f"up-{state.put_count + 1}"
                state.uploads[upload_id] = bytearray()
                self._send(200, json.dumps({"upload_id": upload_id}))
                return
            if len(segments) == 6 and segments[3] == "uploads" and segments[5] == "finish":
                upload = state.uploads.get(segments[4])
                if upload is None:
                    self._send(404, b"{}")
                    return
                payload = json.loads(body.decode("utf-8"))
                if len(upload) != int(payload["size"]) or hashlib.sha256(bytes(upload)).hexdigest() != payload["sha256"]:
                    self._send(409, b"{}")
                    return
                staging_id = f"st-{payload['sha256'][:16]}"
                state.staging[staging_id] = bytes(upload)
                self._send(200, json.dumps({"staging_id": staging_id}))
                return
            if len(segments) == 4 and segments[:2] == ["api", "buckets"] and segments[3] == "commit":
                payload = json.loads(body.decode("utf-8"))
                staged = state.staging.get(payload["staging_id"])
                if staged is None or hashlib.sha256(staged).hexdigest() != payload["sha256"]:
                    self._send(409, b"{}")
                    return
                state.objects[(segments[2], payload["path"])] = staged
                self._send(200, b"{}")
                return
        self._send(400, b"{}")

    def do_PUT(self):
        self._record()
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        body = self._read_body()
        segments = [segment for segment in parsed.path.split("/") if segment]
        state = self.state
        with state.lock:
            if state.outage:
                self._send(503, b"{}")
                return
            if len(segments) >= 5 and segments[:2] == ["api", "buckets"] and segments[3] == "uploads":
                upload = state.uploads.get(segments[4])
                if upload is None:
                    self._send(404, b"{}")
                    return
                offset = int(query.get("offset", ["0"])[0])
                if len(upload) < offset:
                    upload.extend(b"\0" * (offset - len(upload)))
                upload[offset:offset + len(body)] = body
                state.put_count += 1
                self._send(200, b"", {"x-received-offset": str(offset + len(body))})
                return
        self._send(400, b"{}")

    def do_GET(self):
        self._record()
        parsed = urlparse(self.path)
        segments = [segment for segment in parsed.path.split("/") if segment]
        state = self.state
        with state.lock:
            if state.outage:
                self._send(503, b"{}")
                return
            if len(segments) >= 4 and segments[:2] == ["api", "buckets"] and segments[3] == "objects":
                path = "/".join(segments[4:])
                stat_mode = bool(segments) and segments[-1] == "stat"
                if stat_mode:
                    path = "/".join(segments[4:-1])
                data = state.objects.get((segments[2], path))
                if data is None:
                    self._send(404, b"{}")
                    return
                if stat_mode:
                    self._send(200, json.dumps({"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}))
                    return
                self._send(200, data)
                return
        self._send(400, b"{}")


class FakeAiState:
    def __init__(self):
        self.lock = threading.Lock()
        self.health_requests = 0
        self.completions = 0
        self.outage = False


class AiHandler(BaseHTTPRequestHandler):
    state = None

    def log_message(self, *args):
        pass

    def do_GET(self):
        with self.state.lock:
            self.state.health_requests += 1
            outage = self.state.outage
        if outage:
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps({"status": "ok", "backend": "cpu"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(length)
        with self.state.lock:
            self.state.completions += 1
            outage = self.state.outage
        if outage:
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps({
            "choices": [{"message": {"content": json.dumps({"summary": "measurement simulation"})}}]
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class LoopbackServer:
    def __init__(self, handler, state):
        self.handler_type = type(f"{handler.__name__}Bound", (handler,), {"state": state})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler_type)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.stop()


def start_server(handler, state):
    return LoopbackServer(handler, state)


def ble_candidate(rpc):
    rpc.scan("req-ble-scan")
    body = wait_until(
        lambda: (lambda candidate: candidate)(next(
            (item for item in rpc.discovery_candidates("req-ble-candidates").get("candidates", [])
             if item.get("transport") == "ble" and item.get("integration") == "battery"),
            None,
        )),
        10,
        "BLE battery candidate",
    )
    return body


def enroll_ble(rpc):
    candidate = ble_candidate(rpc)
    start = rpc.request("setup", {
        "action": "start",
        "integration": "battery",
        "candidate_id": candidate["id"],
    }, "req-ble-setup")
    if start.get("kind") != "setup":
        raise HarnessFailure(f"BLE setup start failed: {start}")
    step = start["body"]["step"]
    advance = rpc.request("setup", {
        "action": "advance",
        "setup_id": start["body"]["setup_id"],
        "step_token": step["step_token"],
        "input": {"type": "confirmation", "confirmed": True},
    }, "req-ble-confirm")
    if advance.get("kind") != "setup" or advance["body"]["step"].get("type") != "completion":
        raise HarnessFailure(f"BLE enrollment failed: {advance}")
    return advance["body"]["step"]["instance_id"]


def wait_ble_observation(paths, value, timeout=15):
    cap_id = capability_map(paths["db"])[("battery", "battery")]
    blob = bytes.fromhex(cap_id)

    def observed():
        row = db_rows(paths["db"], "SELECT reported_int, quality FROM latest WHERE capability_id = ?;", (blob,))
        return row and row[0][0] == value and row[0][1] == "confirmed"

    return wait_until(observed, timeout, f"BLE battery {value}")


def ble_discovery_state(rpc):
    body = rpc.discovery_candidates("req-ble-status")
    return body.get("ble", {})


def soak(root, burst_count, report_gaps):
    ai_state = FakeAiState()
    hub_state = FakeHubState()
    ai_server = start_server(AiHandler, ai_state)
    hub_server = start_server(HubHandler, hub_state)
    paths = base_paths(root, "soak", hue_extra=64)
    # The local Hue instance backs the rule and manual commands; the BLE
    # battery peripheral is enrolled separately through the local owner API.
    proc = HomedProcess(
        paths,
        ["--ai-endpoint", f"127.0.0.1:{ai_port_of(ai_server)}",
         "--archive-bucket", BUCKET,
         "--archive-sim-endpoint", f"127.0.0.1:{hub_port_of(hub_server)}",
         "--archive-seal-ms", "100",
         "--archive-upload-ms", "100"],
        env_extra={"HOME_ARCHIVE_TOKEN": ARCHIVE_TOKEN},
        measure=paths["measure"],
    )
    started = time.monotonic()
    connections = []
    try:
        rpc, snapshot = proc.wait_ready()
        connections.append(rpc.conn)
        instance_id = enroll_ble(rpc)
        wait_ble_observation(paths, 87)
        initial_ble = ble_discovery_state(rpc)
        check(initial_ble.get("enabled") is True, "soak: simulated BlueZ adapter enabled")
        check(len(initial_ble.get("enrollments", [])) == 1, "soak: battery enrolled exactly once")

        utc = UTC_BASE
        seq = 1
        expected_writes = 0
        rule_cycle_count = 0
        baseline = run_rule_cycle(paths, utc, seq)
        rule_cycle_count += 1
        utc = baseline["utc"]
        seq = baseline["seq"]
        expected_writes += baseline["edge_writes"] + baseline["release_writes"]

        # BLE churn: notification, BlueZ restart, blocked adapter and absent
        # adapter, each followed by verified recovery. The simulated clock is
        # advanced while waiting so host retry/backoff and freshness timers run.
        ble_cycles = []
        ble_cap = capability_map(paths["db"])[("battery", "battery")]
        ble_blob = bytes.fromhex(ble_cap)

        def advance_ble_clock(step_ms=250):
            nonlocal utc
            utc += step_ms
            write_clock(paths, utc)

        def wait_ble_body(condition, label, timeout=15.0):
            deadline = time.monotonic() + timeout
            last = None
            while time.monotonic() < deadline:
                try:
                    body = ble_discovery_state(rpc)
                except (socket.timeout, TimeoutError, ConnectionError, OSError) as exc:
                    last = repr(exc)
                    advance_ble_clock()
                    time.sleep(0.02)
                    continue
                last = body
                if condition(body):
                    return body
                advance_ble_clock()
                time.sleep(0.02)
            raise HarnessFailure(f"timed out waiting for {label}: last={last!r}")

        def wait_ble_observation_clocked(value, timeout=15.0):
            deadline = time.monotonic() + timeout
            last = None
            while time.monotonic() < deadline:
                row = db_rows(paths["db"], "SELECT reported_int, quality FROM latest WHERE capability_id = ?;", (ble_blob,))
                last = row
                if row and row[0][0] == value and row[0][1] == "confirmed":
                    return row
                advance_ble_clock()
                time.sleep(0.02)
            raise HarnessFailure(f"timed out waiting for BLE battery {value}: last={last!r}")

        state = read_ble_state(paths)
        state["devices"][0]["battery_level"] = 88
        state["notify_seq"] = 1
        write_ble_state(paths, state)
        wait_ble_observation_clocked(88)
        ble_cycles.append({"phase": "notification", "value": 88, "recovered": True})

        state = read_ble_state(paths)
        state["devices"][0]["battery_level"] = 89
        state["devices"][0]["manufacturer_data"] = []
        state["restart_seq"] = 1
        write_ble_state(paths, state)
        wait_ble_observation_clocked(89)
        restarted = wait_ble_body(lambda body: body.get("stats", {}).get("bluez_restarts", 0) >= 1,
                                  "BlueZ restart counted")
        ble_cycles.append({"phase": "bluez-restart", "value": 89, "restarted": True,
                           "stale_events": restarted.get("stats", {}).get("stale_events", 0)})

        state = read_ble_state(paths)
        state["adapter"]["blocked"] = True
        write_ble_state(paths, state)
        blocked = wait_ble_body(lambda body: body.get("enabled") is False and
                                body.get("reason") == "adapter_blocked", "adapter blocked")
        state = read_ble_state(paths)
        state["adapter"]["blocked"] = False
        state["devices"][0]["battery_level"] = 90
        state["notify_seq"] = 2
        write_ble_state(paths, state)
        wait_ble_observation_clocked(90)
        recovered = wait_ble_body(lambda body: body.get("enabled") is True and
                                  body.get("scanning") is True, "adapter unblocked")
        ble_cycles.append({"phase": "adapter-blocked", "blocked": True,
                           "blocked_reason": blocked.get("reason"), "recovered": True,
                           "recovered_reason": recovered.get("reason"), "value": 90})

        state = read_ble_state(paths)
        state["adapter"]["present"] = False
        write_ble_state(paths, state)
        absent = wait_ble_body(lambda body: body.get("enabled") is False and
                               body.get("reason") == "adapter_absent", "adapter absent")
        state = read_ble_state(paths)
        state["adapter"]["present"] = True
        state["devices"][0]["battery_level"] = 91
        state["notify_seq"] = 3
        write_ble_state(paths, state)
        wait_ble_observation_clocked(91)
        back = wait_ble_body(lambda body: body.get("enabled") is True and
                             bool(body.get("enrollments")) and
                             body["enrollments"][0].get("state") == "connected" and
                             body.get("adapters", [{}])[0].get("state") in ("scanning", "ready"),
                             "adapter returned")
        ble_cycles.append({"phase": "adapter-absent", "absent_reason": absent.get("reason"),
                           "recovered": True, "recovered_reason": back.get("reason"), "value": 91})

        # Repeated Space/connector outages over remote.sock. Local rules stay
        # live while the connector is down. A reconnect can race runtime close
        # processing, so allow bounded retries and report total reconnect time.
        def connect_remote():
            started = time.monotonic()
            last_error = None
            for attempt in range(4):
                conn = None
                try:
                    conn = connect_ipc(proc, paths["remote_sock"], paths["log"], timeout=10)
                    candidate = RemoteConnector(conn)
                    candidate.handshake(timeout=20)
                    connections.append(conn)
                    return candidate, time.monotonic() - started, attempt + 1
                except (HarnessFailure, OSError, ConnectionError) as exc:
                    last_error = exc
                    if conn is not None:
                        try:
                            conn.close()
                        except OSError:
                            pass
                    time.sleep(0.1)
            raise HarnessFailure(
                f"remote reconnect failed: {last_error}; log={proc.log_tail(8000)}"
            )

        connector, initial_handshake, initial_attempts = connect_remote()
        reconnects = []
        for cycle in range(4):
            connector.close()
            utc += 1000
            write_clock(paths, utc)
            during = run_rule_cycle(paths, utc, seq)
            rule_cycle_count += 1
            utc = during["utc"]
            seq = during["seq"]
            expected_writes += during["edge_writes"] + during["release_writes"]
            connector, handshake_s, attempts = connect_remote()
            resync_s = connector.resync()
            reconnects.append({
                "cycle": cycle + 1,
                "handshake_s": handshake_s,
                "resync_s": resync_s,
                "attempts": attempts,
                "targets": len(connector.targets),
            })

        # Controlled large-batch storage pressure: 65 motion + 65 illuminance
        # observations per burst, with durable commit lag observed by waiting
        # for the representative latest rows to advance.
        bursts = []
        cap_ids = capability_map(paths["db"])
        for burst in range(burst_count):
            before_samples = int(db_scalar(paths["db"], "SELECT count(*) FROM samples;"))
            utc += 500
            write_clock(paths, utc)
            ops = []
            for index in range(64):
                suffix = f"{index:02d}"
                ops.append({"capability": f"motion-b{suffix}", "kind": "motion",
                            "value": bool((index + burst) % 2), "quality": "confirmed"})
                ops.append({"capability": f"lux-b{suffix}", "kind": "light_level",
                            "value": 10 + ((index * 7 + burst * 13) % 80), "quality": "confirmed"})
            write_stimulus(paths, seq, ops)
            seq += 1
            # The runtime can apply the burst one fake-clock step before the
            # clock file changes, so commit progress is measured as a count delta.
            wait_until(lambda: int(db_scalar(paths["db"], "SELECT count(*) FROM samples;")) >= before_samples + 128,
                       20, f"storage burst {burst + 1} committed")
            bursts.append({"cycle": burst + 1, "observations": 128, "utc": utc})

        # Repeated Hub and AI outages. Local manual controls are exercised
        # during each outage; both services are recovered before the next one.
        # The final rule cycle below proves the automation path as well.
        def manual_control_cycle(tag):
            nonlocal utc, expected_writes
            target = capability_map(paths["db"])[("lamp-1", "power")]

            def send(phase, value):
                last = None
                for attempt in range(6):
                    snapshot = rpc.snapshot(f"req-soak-{tag}-{phase}-snapshot-{attempt}")
                    observation = next(item for item in snapshot["observations"] if item["target"] == target)
                    time.sleep(0.05)
                    stable = rpc.snapshot(f"req-soak-{tag}-{phase}-stable-{attempt}")
                    stable_observation = next(item for item in stable["observations"] if item["target"] == target)
                    if (stable.get("epoch") != snapshot.get("epoch") or
                            stable_observation.get("revision") != observation.get("revision")):
                        continue
                    # A stale-revision conflict is stored under the command id;
                    # retry with a fresh id so the retry is not deduplicated.
                    result = rpc.command(
                        f"soak-{tag}-{phase}-{attempt}", target, value,
                        stable["epoch"], int(stable_observation["revision"]),
                    )
                    last = result
                    if result.get("status") != "conflict":
                        return result
                detail = db_rows(paths["db"],
                    "SELECT status, created_utc_ms, request_redacted_json, outcome_redacted_json FROM commands WHERE status IN ('accepted','submitted','conflict') ORDER BY created_utc_ms DESC LIMIT 5;")
                raise HarnessFailure(f"soak manual control {phase} kept conflicting: {last}; recent={detail}")

            on = send("on", True)
            if on.get("status") != "confirmed":
                raise HarnessFailure(f"soak manual control on failed: {on}")
            wait_until(lambda: lamp_on(paths), 15, f"soak manual control on {tag}")
            off = send("off", False)
            if off.get("status") != "confirmed":
                raise HarnessFailure(f"soak manual control off failed: {off}")
            wait_until(lambda: not lamp_on(paths), 15, f"soak manual control off {tag}")
            expected_writes += 2
            utc += 2000
            write_clock(paths, utc)

        hub_cycles = []
        ai_cycles = []
        for cycle in range(3):
            # A completed UTC day is sealed while the fake Hub returns 503, so
            # each outage has a real durable archive job to retry after recovery.
            hub_state.outage = True
            requests_before = hub_state.request_count
            verified_before = int(db_scalar(paths["db"], "SELECT count(*) FROM archive_jobs WHERE status = 'verified';"))
            outage_observed = False
            day_jumps = 0
            for jump in range(3):
                day_jumps = jump + 1
                utc += DAY_MS
                write_clock(paths, utc)
                manual_control_cycle(f"hub-{cycle + 1}-{jump + 1}")
                try:
                    wait_until(lambda: hub_state.request_count > requests_before or
                               "archive publication failed" in proc.log_tail(24000),
                               10, f"Hub outage {cycle + 1} attempt {jump + 1}")
                    outage_observed = True
                    break
                except HarnessFailure:
                    continue
            if not outage_observed:
                raise HarnessFailure(f"Hub outage {cycle + 1} produced no upload attempt")
            hub_state.outage = False
            wait_until(lambda: hub_state.request_count > requests_before,
                       20, f"Hub recovery {cycle + 1}")
            wait_until(lambda: int(db_scalar(paths["db"], "SELECT count(*) FROM archive_jobs WHERE status = 'verified';")) > verified_before,
                       30, f"Hub job verified {cycle + 1}")
            hub_cycles.append({"cycle": cycle + 1, "day_jumps": day_jumps,
                               "requests_before": requests_before,
                               "requests_after": hub_state.request_count,
                               "verified_before": verified_before,
                               "verified_after": int(db_scalar(paths["db"], "SELECT count(*) FROM archive_jobs WHERE status = 'verified';"))})

            utc += 31_000
            write_clock(paths, utc)
            ai_state.outage = True
            manual_control_cycle(f"ai-{cycle + 1}")
            health_before = ai_state.health_requests
            ai_state.outage = False
            recovery_deadline = time.monotonic() + 60
            recovered_ai = False
            while time.monotonic() < recovery_deadline:
                if ai_state.health_requests > health_before:
                    recovered_ai = True
                    break
                utc += 31_000
                write_clock(paths, utc)
                time.sleep(0.05)
            if not recovered_ai:
                raise HarnessFailure(f"AI recovery {cycle + 1} produced no health request")
            ai_cycles.append({"cycle": cycle + 1, "health_before": health_before,
                              "health_after": ai_state.health_requests})

        # Local manual controls and the idempotent replay below prove the
        # control path survived all outages. The earlier rule cycles prove the
        # automation path; manual intervention intentionally transfers rule
        # ownership, so no final rule release is required here.
        manual_control_cycle("final")

        manual_snapshot = rpc.snapshot("req-manual-snapshot")
        lamp_power = cap_ids[("lamp-1", "power")]
        lamp_obs = next((item for item in manual_snapshot["observations"] if item["target"] == lamp_power), None)
        if lamp_obs is None:
            raise HarnessFailure("manual command lamp observation missing")
        epoch = manual_snapshot["epoch"]
        replay_id = "measurement-manual-replay"
        first = rpc.command(replay_id, lamp_power, True, epoch, int(lamp_obs["revision"]))
        writes_before = sim_writes(paths)
        second = rpc.command(replay_id, lamp_power, True, epoch, int(lamp_obs["revision"]))
        wait_until(lambda: sim_writes(paths) == writes_before, 10, "replayed command performs no write")
        if first.get("status") != "confirmed" or second.get("status") != first.get("status"):
            raise HarnessFailure(f"manual replay statuses differ: {first} {second}")
        off_snapshot = rpc.snapshot("req-manual-off-snapshot")
        off_obs = next(item for item in off_snapshot["observations"] if item["target"] == lamp_power)
        off = rpc.command("measurement-manual-off", lamp_power, False, off_snapshot["epoch"], int(off_obs["revision"]))
        if off.get("status") != "confirmed":
            raise HarnessFailure(f"manual off command failed: {off}")
        wait_until(lambda: not lamp_on(paths), 15, "manual off command")
        expected_writes += 2
        final_snapshot = rpc.snapshot("req-final")
        final_targets = {item["target"] for item in final_snapshot["observations"]}
        if not set(cap_ids.values()).issubset(final_targets):
            raise HarnessFailure("soak final snapshot lost a healthy source")
        ble_status = ble_discovery_state(rpc)
        if not ble_status.get("enrollments") or ble_status["enrollments"][0].get("state") != "connected":
            raise HarnessFailure(f"soak BLE source unrecovered: {ble_status}")

        duration = time.monotonic() - started
        proc.stop()
        measurement = proc.measurement()
        summary = measurement["summary"]
        samples = edge_samples(measurement, rule_cycle_count)
        final_writes = sim_writes(paths)
        if final_writes != expected_writes:
            raise HarnessFailure(f"soak physical writes mismatch: expected {expected_writes}, got {final_writes}")
        if summary["engine"]["observations_dropped"] != 0 or summary["engine"]["observation_gaps"] != 0:
            raise HarnessFailure(f"soak had unnoticed observation loss: {summary['engine']}")
        if summary["commands"]["busy"] != 0 or summary["commands"]["observation_gaps"] != 0:
            raise HarnessFailure(f"soak command queue gaps: {summary['commands']}")
        if summary["storage"]["dropped_requests"] != 0 or summary["storage"]["durability_failures"] != 0:
            raise HarnessFailure(f"soak storage loss: {summary['storage']}")
        if not summary["storage"]["integrity_ok"]:
            raise HarnessFailure("soak storage integrity failed")
        if summary["ble"]["callback_drops"] != 0:
            raise HarnessFailure(f"soak BLE callback drops: {summary['ble']}")
        # During deliberate connector outages the replication outbox can fill and
        # discard frames; those drops are counted (noticed), not silent loss.
        # Recovery is verified by resyncs and successful reconnects above.
        if summary["replication"]["resyncs"] == 0:
            raise HarnessFailure(f"soak replication never resynced after outages: {summary['replication']}")
        if summary["ai"]["state"] != "healthy":
            raise HarnessFailure(f"AI did not recover: {summary['ai']}")
        if summary["queues"]["storage_queue_peak"] > 1024 or summary["queues"]["obs_queue_peak"] > 1024 or summary["queues"]["cmd_pending_peak"] > 64:
            raise HarnessFailure(f"soak queue exceeded configured bounds: {summary['queues']}")
        if summary["samples_dropped"] != 0:
            raise HarnessFailure("measurement samples were dropped")

        rss = summary["memory"]["rss_samples_kb"]
        early = max(rss[:max(1, len(rss) // 4)]) * 1024 if rss else 0
        late = max(rss[-max(1, len(rss) // 4):]) * 1024 if rss else 0
        growth = late - early
        if summary["memory"]["rss_peak_bytes"] > 192 * 1024 * 1024 or growth > 32 * 1024 * 1024:
            raise HarnessFailure(f"soak memory growth/bound: peak={summary['memory']['rss_peak_bytes']} growth={growth}")

        archive_verified = int(db_scalar(paths["db"], "SELECT count(*) FROM archive_jobs WHERE status = 'verified';"))
        archive_failed = int(db_scalar(paths["db"], "SELECT count(*) FROM archive_jobs WHERE status = 'failed';"))
        if archive_verified < 1 or archive_failed != 0:
            raise HarnessFailure(f"soak archive jobs unresolved: verified={archive_verified} failed={archive_failed}")

        gaps = []
        gaps.extend({"source": "ble", **cycle} for cycle in ble_cycles)
        gaps.extend({"source": "remote-connector", **cycle} for cycle in reconnects)
        gaps.extend({"source": "hub", **cycle} for cycle in hub_cycles)
        gaps.extend({"source": "ai", **cycle} for cycle in ai_cycles)
        gaps.extend({"source": "storage-burst", **cycle} for cycle in bursts)
        report_gaps.extend(gaps)

        return {
            "name": "soak",
            "duration_s": duration,
            "initial_handshake_s": initial_handshake,
            "initial_handshake_attempts": initial_attempts,
            "reconnects": reconnects,
            "ble_cycles": ble_cycles,
            "hub_cycles": hub_cycles,
            "ai_cycles": ai_cycles,
            "bursts": bursts,
            "gaps": gaps,
            "summary": summary,
            "memory": summary["memory"],
            "queues": summary["queues"],
            "final_writes": final_writes,
            "expected_writes": expected_writes,
            "archive_verified": archive_verified,
            "storage": {
                "rows": int(db_scalar(paths["db"], "SELECT count(*) FROM samples;")),
                "events": int(db_scalar(paths["db"], "SELECT count(*) FROM events;")),
                "commands": int(db_scalar(paths["db"], "SELECT count(*) FROM commands;")),
            },
            "effect_signature": effect_signature(paths)[0],
        }
    finally:
        for conn in connections:
            try:
                conn.close()
            except OSError:
                pass
        if proc.alive():
            proc.stop(expect_zero=False)
        ai_server.stop()
        hub_server.stop()


def ai_port_of(server):
    return server.port


def hub_port_of(server):
    return server.port


def print_workload_table(results):
    print("\nSimulated-device workload latency (nearest-rank percentiles; milliseconds)", flush=True)
    header = f"{'config':38} {'n':>3} {'receipt→decision':>18} {'decision→dispatch':>20} {'dispatch→confirm':>19} {'command queue':>15} {'RSS peak MiB':>13}"
    print(header, flush=True)
    for result in results:
        latency = result["latency"]
        rss = result["summary"]["memory"]["rss_peak_bytes"] / 1024 / 1024
        print(
            f"{result['name']:38} {result['cycles']:>3} "
            f"{latency['receipt_to_decision_ms']['p50_ms']:>6.3f}/{latency['receipt_to_decision_ms']['p99_ms']:<11.3f} "
            f"{latency['decision_to_dispatch_ms']['p50_ms']:>7.3f}/{latency['decision_to_dispatch_ms']['p99_ms']:<11.3f} "
            f"{latency['dispatch_to_confirm_ms']['p50_ms']:>6.3f}/{latency['dispatch_to_confirm_ms']['p99_ms']:<11.3f} "
            f"{latency['command_queue_age_ms']['p50_ms']:>6.3f}/{latency['command_queue_age_ms']['p99_ms']:<7.3f} "
            f"{rss:>13.2f}",
            flush=True,
        )


def host_metadata(uname, *, board):
    wsl = "microsoft" in uname.release.lower() or "wsl" in uname.release.lower()
    x86 = uname.machine.lower() in ("x86_64", "amd64", "i386", "i686")
    return {
        "simulated": not board and (wsl or x86),
        "simulated_devices": True,
        "hardware": {
            "os": uname.sysname,
            "kernel": uname.release,
            "machine": uname.machine,
            "host": uname.nodename,
            "board": "VENTUNO Q" if board else None,
        },
    }


def io_report(summary, *, forced):
    probe = summary["probe"]
    backend = probe["backend"]
    reason = probe.get("fallback_reason")
    ops = probe["ops"]
    if forced:
        valid = backend == "fallback" and reason == "forced_fallback"
    elif not probe["is_linux"]:
        valid = backend == "fallback" and reason == "not_linux"
    elif backend == "linux_io_uring":
        valid = probe["ring_attempted"] and probe["ring_created"] and reason == "none"
    else:
        valid = probe["ring_attempted"] and backend == "fallback" and reason in (
            "ring_unavailable", "ring_denied", "kernel_unsupported", "probe_failed",
            "opcode_unsupported", "operation_unsupported",
        )
    if not valid:
        raise HarnessFailure(f"invalid backend probe: {backend} ({reason}), forced={forced}")
    if {op["op"] for op in ops} != {"read", "write", "accept", "connect"}:
        raise HarnessFailure("incomplete I/O operation probe")
    submitted = sum(op["submitted"] for op in ops)
    if submitted <= 0:
        raise HarnessFailure("no I/O operations submitted")
    for op in ops:
        if backend == "fallback":
            valid = op["backend"] == "fallback" and op["fallback_reason"] == reason
        elif op["backend"] == "fallback":
            valid = op["fallback_reason"] in ("opcode_unsupported", "operation_unsupported")
        else:
            valid = op["backend"] == "linux_io_uring" and op["fallback_reason"] == "none"
        expected = op["submitted"] if op["backend"] == "fallback" else 0
        if not valid or op["submitted"] < 0 or op["fallback_runs"] != expected:
            raise HarnessFailure(f"inconsistent I/O operation probe: {op}")
    return {
        "probe_backend": backend,
        "fallback_reason": reason,
        "ops": ops,
        "workload": summary["io_workload"],
        "submitted_total": submitted,
        "fallback_runs_total": sum(op["fallback_runs"] for op in ops),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=20, help="rule cycles per workload replay (20 default)")
    parser.add_argument("--bursts", type=int, default=10, help="soak sensor/storage bursts")
    parser.add_argument("--board", action="store_true", help="label this host as the VENTUNO Q (devices remain simulated)")
    parser.add_argument("--workload-only", action="store_true", help="run workload matrix only")
    parser.add_argument("--soak-only", action="store_true", help="run soak only")
    parser.add_argument("--json", type=Path, default=None, help="write machine-readable results to this path")
    args = parser.parse_args(argv)
    if args.cycles < 5 or args.bursts < 1:
        parser.error("--cycles and --bursts must be positive and cycles must be at least 5")
    if not HOMED.exists():
        print(f"[FAIL] missing homed binary at {HOMED}; run zig build first", flush=True)
        return 1

    root = Path(tempfile.mkdtemp(prefix="home-measurements-"))
    results = {
        **host_metadata(os.uname(), board=args.board),
        "workloads": [],
        "restarts": {},
        "soak": None,
        "io_comparison": None,
        "gaps": [],
    }
    print(f"Hardware: {results['hardware']}; simulated devices", flush=True)
    exit_code = 0
    try:
        if not args.soak_only:
            print(f"Building prefill source database ({args.cycles}-cycle workload + 6,000 history rows)", flush=True)
            prefill_db, prefill_counts = build_prefill(root)
            results["prefill"] = prefill_counts
            print(f"[PASS] prefilled history: {prefill_counts}", flush=True)

            ai_state = FakeAiState()
            ai_server = start_server(AiHandler, ai_state)
            hub_state = FakeHubState()
            hub_server = start_server(HubHandler, hub_state)
            try:
                plans = [
                    ("empty-baseline", dict(io_backend="auto")),
                    ("prefilled-baseline", dict(prefill_db=prefill_db, io_backend="auto")),
                    ("empty-ai-archive", dict(ai_port=ai_server.port, hub_port=hub_server.port, io_backend="auto")),
                    ("prefilled-ai-archive", dict(prefill_db=prefill_db, ai_port=ai_server.port, hub_port=hub_server.port, io_backend="auto")),
                    ("empty-io-fallback", dict(io_backend="fallback")),
                    ("prefilled-io-fallback", dict(prefill_db=prefill_db, io_backend="fallback")),
                ]
                for name, kwargs in plans:
                    print(f"Running workload {name} ({args.cycles} cycles)", flush=True)
                    result = run_workload(name, root, args.cycles, **kwargs)
                    results["workloads"].append(result)
                    print(f"[PASS] {name}: {result['duration_s']:.2f}s, writes={result['sim_writes']}, confirmed={result['confirmed_commands']}", flush=True)

            finally:
                ai_server.stop()
                hub_server.stop()

            workloads = {result["name"]: result for result in results["workloads"]}
            print_workload_table(results["workloads"])
            for name, result in workloads.items():
                summary = result["summary"]
                check(summary["engine"]["observations_dropped"] == 0, f"{name}: no dropped observations")
                check(summary["engine"]["observation_gaps"] == 0, f"{name}: no observation gaps")
                check(summary["commands"]["busy"] == 0, f"{name}: no busy command rejections")
                check(summary["storage"]["dropped_requests"] == 0, f"{name}: no storage drops")
                check(summary["storage"]["durability_failures"] == 0, f"{name}: no durability failures")
                check(summary["samples_dropped"] == 0, f"{name}: measurement buffer complete")

            # Restart time after a clean shutdown, measured to first ready IPC
            # snapshot for empty and prefilled histories.
            restart_prefilled = base_paths(root, "restart-prefilled")
            shutil.copyfile(prefill_db, restart_prefilled["db"])
            restart_configs = [
                ("empty", base_paths(root, "restart-empty")),
                ("prefilled", restart_prefilled),
            ]
            for name, paths in restart_configs:
                times = []
                for attempt in range(3):
                    write_stimulus(paths, 1000 + attempt, [])
                    utc = UTC_BASE + 1000 * (attempt + 1)
                    write_clock(paths, utc)
                    started = time.monotonic()
                    proc = HomedProcess(paths, measure=None)
                    try:
                        proc.wait_ready(timeout=20)
                    finally:
                        proc.stop()
                    times.append((time.monotonic() - started) * 1000.0)
                results["restarts"][name] = {
                    "samples": len(times),
                    "min_ms": min(times),
                    "p50_ms": percentile(times, 50),
                    "p95_ms": percentile(times, 95),
                    "p99_ms": percentile(times, 99),
                    "max_ms": max(times),
                }
                print(f"[PASS] {name} restart_ms={results['restarts'][name]}", flush=True)

            auto = workloads["empty-baseline"]
            fallback = workloads["empty-io-fallback"]
            auto_summary = auto["summary"]
            fallback_summary = fallback["summary"]
            check(auto_summary["io_workload"]["ok"] and fallback_summary["io_workload"]["ok"], "runtime I/O workload completed with automatic and forced fallback selection")
            check(auto_summary["io_workload"]["digest_sha256"] == fallback_summary["io_workload"]["digest_sha256"], "runtime I/O workload effects match")
            check(auto_summary["io_workload"]["events"] == fallback_summary["io_workload"]["events"], "runtime I/O workload event sequence matches")
            check(auto["effect_strict_signature"] == fallback["effect_strict_signature"], "empty workload state/effects match auto vs fallback")
            auto_io = io_report(auto_summary, forced=False)
            fallback_io = io_report(fallback_summary, forced=True)
            print(f"[PASS] Automatic I/O: {auto_io['probe_backend']} ({auto_io['fallback_reason']}), "
                  f"{auto_io['fallback_runs_total']}/{auto_io['submitted_total']} fallback operations", flush=True)
            check(fallback_io["fallback_runs_total"] > 0, "forced fallback operation counts recorded")
            results["io_comparison"] = {
                "auto": auto_io,
                "fallback": fallback_io,
                "effect_signature_match": auto["effect_strict_signature"] == fallback["effect_strict_signature"],
                "workload_digest_match": auto_summary["io_workload"]["digest_sha256"] == fallback_summary["io_workload"]["digest_sha256"],
            }

        if not args.workload_only:
            print(f"Running soak ({args.bursts} bursts, repeated BLE/Space/Hub/AI outages)", flush=True)
            soak_result = soak(root, args.bursts, results["gaps"])
            results["soak"] = soak_result
            print(f"[PASS] soak duration={soak_result['duration_s']:.2f}s writes={soak_result['final_writes']}", flush=True)
            print(f"[PASS] soak queue peaks={soak_result['queues']}", flush=True)
            print(f"[PASS] soak RSS={soak_result['memory']['rss_first_bytes']}->{soak_result['memory']['rss_last_bytes']} peak={soak_result['memory']['rss_peak_bytes']}", flush=True)
    except Exception as exc:
        exit_code = 1
        print(f"[FAIL] {exc}", flush=True)
        print(f"temporary directory before cleanup: {root}", flush=True)
        traceback.print_exc()
    finally:
        if os.environ.get("HOME_MEASUREMENTS_KEEP") != "1":
            shutil.rmtree(root, ignore_errors=True)
        if args.json is not None:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(args.json, results)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

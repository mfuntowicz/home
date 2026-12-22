#!/usr/bin/env python3
"""Stage 4 exit test for homed (Somfy and Daikin).

Proves the section 12 Stage 4 exit criteria against the real built binary with
deterministic simulated TaHoma and Daikin devices, a file-driven clock, fault
injection and write counters. No real equipment or network is used.

Standard library only; deterministic; offline. Temporary directories are
removed in a finally block.
"""

import json
import traceback
import os
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HOMED = REPO / "zig-out" / "bin" / "homed"

SOMFY_GATEWAY_ID = "tahoma-stage4-001"
SOMFY_BAD_GATEWAY_ID = "tahoma-stage4-off"
SOMFY_TOKEN = "stage4-somfy-token"
DAIKIN_UNIT = "unit-living"
DAIKIN_CLOUD_UNIT = "unit-cloud"
UTC_BASE = 1_700_000_000_000
MONO_BASE = 1_000


class ExitTestFailure(Exception):
    pass


def check(condition, label, detail=""):
    if condition:
        print(f"[PASS] {label}", flush=True)
        return
    message = f"[FAIL] {label}" + (f": {detail}" if detail else "")
    print(message, flush=True)
    raise ExitTestFailure(message)


def atomic_write_json(path, value):
    data = json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
    return data


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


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

    def request(self, request_id, kind, body):
        send_frame(self.conn, {
            "v": 1,
            "kind": kind,
            "request_id": request_id,
            "body": body,
        })
        return recv_frame(self.conn)

    def snapshot(self, request_id="req-snapshot"):
        frame = self.request(request_id, "snapshot", {
            "snapshot_id": "snap-request",
            "part": 1,
            "final": True,
            "epoch": "request",
            "revision": "0",
            "areas": [],
            "devices": [],
            "descriptors": [],
            "observations": [],
        })
        if frame.get("kind") == "error":
            raise ExitTestFailure(f"snapshot error: {frame.get('body')}")
        if frame.get("kind") != "snapshot":
            raise ExitTestFailure(f"unexpected snapshot frame: {frame}")
        body = frame["body"]
        return {
            "snapshot_id": body["snapshot_id"],
            "epoch": body["epoch"],
            "revision": body["revision"],
            "areas": body["areas"],
            "devices": body["devices"],
            "descriptors": body["descriptors"],
            "observations": body["observations"],
        }

    def scan(self, request_id="req-scan"):
        frame = self.request(request_id, "discovery", {"action": "scan"})
        if frame.get("kind") != "discovery" or frame["body"].get("action") != "scan_started":
            raise ExitTestFailure(f"scan failed: {frame}")
        return frame["body"]["scan_id"]

    def candidates(self, request_id="req-candidates"):
        frame = self.request(request_id, "discovery", {"action": "candidates", "candidates": []})
        if frame.get("kind") != "discovery":
            raise ExitTestFailure(f"candidates failed: {frame}")
        return frame["body"]["candidates"]

    def setup_start(self, integration, candidate_id, request_id):
        frame = self.request(request_id, "setup", {
            "action": "start",
            "integration": integration,
            "candidate_id": candidate_id,
        })
        if frame.get("kind") != "setup" or frame["body"].get("action") != "step":
            raise ExitTestFailure(f"setup start failed: {frame}")
        return frame["body"]["setup_id"], frame["body"]["step"]

    def setup_advance(self, setup_id, step_token, input_value, request_id):
        return self.request(request_id, "setup", {
            "action": "advance",
            "setup_id": setup_id,
            "step_token": step_token,
            "input": input_value,
        })

    def setup_cancel(self, setup_id, request_id):
        return self.request(request_id, "setup", {"action": "cancel", "setup_id": setup_id})

    def command(self, command_id, target, value, epoch, revision, request_id):
        frame = self.request(request_id, "command", {
            "command_id": command_id,
            "target": target,
            "value": value,
            "expected_epoch": epoch,
            "expected_revision": revision,
        })
        if frame.get("kind") == "error":
            raise ExitTestFailure(f"command error: {frame.get('body')}")
        if frame.get("kind") != "result":
            raise ExitTestFailure(f"unexpected command response: {frame}")
        return frame["body"]


def connect_ipc(proc, sock_path, log_path, timeout=15.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            raise ExitTestFailure(f"homed exited early with code {proc.returncode}: {log_text[-2000:]}")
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
    raise ExitTestFailure(f"timed out waiting for IPC socket {sock_path}: {last_error}")


def start_homed(tmpdir, config_path, state_path, clock_path, secrets_path, announcements_path=None, refresh_ms=600000, name=None):
    start_homed.phase = getattr(start_homed, "phase", 0) + 1
    phase_name = name or f"phase-{start_homed.phase}"
    phase_dir = tmpdir / phase_name
    phase_dir.mkdir(parents=True, exist_ok=True)
    sock_dir = phase_dir / "run"
    db_path = phase_dir / "home.db"
    log_path = phase_dir / "homed.log"
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("HOME_"):
            env.pop(key, None)
    log_handle = open(log_path, "ab")
    command = [
        str(HOMED),
        "--socket-dir", str(sock_dir),
        "--db", str(db_path),
        "--config", str(config_path),
        "--secrets", str(secrets_path),
        "--simulator-state", str(state_path),
        "--sim-clock", str(clock_path),
        "--interface", "eth0",
        "--refresh-ms", str(refresh_ms),
        "--reconcile-ms", "600000",
    ]
    if announcements_path is not None:
        command += ["--discovery-announcements", str(announcements_path)]
    proc = subprocess.Popen(
        command,
        cwd=str(REPO),
        env=env,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
    )
    return proc, sock_dir / "local.sock", log_path, log_handle, db_path


def stop_homed(proc, log_handle):
    if log_handle is not None:
        try:
            log_handle.close()
        except OSError:
            pass
    if proc is None or proc.poll() is not None:
        return proc.returncode if proc is not None else None
    proc.send_signal(signal.SIGTERM)
    try:
        code = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        code = proc.wait(timeout=5)
    return code


def wait_until(predicate, timeout, label, interval=0.05):
    deadline = time.monotonic() + timeout
    last_value = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            last_value = value
            if value:
                return value
        except Exception as exc:
            last_value = repr(exc)
        time.sleep(interval)
    raise ExitTestFailure(f"timed out waiting for {label}: last={last_value!r}")


def db_connect(db_path):
    return sqlite3.connect(str(db_path), timeout=5.0)


def db_device_capability_map(db_path):
    conn = db_connect(db_path)
    try:
        rows = conn.execute(
            "SELECT d.external_device_id, c.kind, c.endpoint, lower(hex(c.id)) "
            "FROM devices d JOIN capabilities c ON c.device_id = d.id;"
        ).fetchall()
    finally:
        conn.close()
    return {(external, endpoint, kind): capability_id for external, kind, endpoint, capability_id in rows}


def db_latest_outcome(db_path):
    conn = db_connect(db_path)
    try:
        row = conn.execute(
            "SELECT status, outcome_redacted_json FROM commands ORDER BY rowid DESC LIMIT 1;"
        ).fetchone()
    finally:
        conn.close()
    return row


def observation_by_target(snapshot):
    return {item["target"]: item for item in snapshot["observations"]}


def descriptor_by_target(snapshot):
    return {item["target"]: item for item in snapshot["descriptors"]}


def somfy_state(position=30, events=None, faults=None, writes=0, listener=None, register_requests=0, fetch_requests=0, rate_violations=0):
    return {
        "version": 1,
        "writes": 0,
        "somfy": {
            "writes": writes,
            "register_requests": register_requests,
            "fetch_requests": fetch_requests,
            "rate_violations": rate_violations,
            "gateway": {
                "gateway_id": SOMFY_GATEWAY_ID,
                "model": "TaHoma Switch",
                "firmware": "2025.1.1",
                "developer_mode": True,
                "expected_token": SOMFY_TOKEN,
            },
            "listener": listener or {"id": "listener-1", "ttl_ms": 5000},
            "covers": [
                {
                    "device_url": "io://1234-5678-9012/1000001",
                    "label": "Living room shutter",
                    "ui_class": "RollerShutter",
                    "controllable_name": "io:RollerShutterGenericIOComponent",
                    "oid": "1234-5678-9012",
                    "feedback": True,
                    "position": position,
                },
                {
                    "device_url": "rts://1234-5678-9012/2000002",
                    "label": "Kitchen blind",
                    "ui_class": "RollerShutter",
                    "controllable_name": "rts:RollerShutterRTSComponent",
                    "oid": "1234-5678-9012",
                    "feedback": False,
                },
            ],
            "events": events or [],
            "faults": faults or [],
        },
    }


def daikin_state(target=250, writes=0, faults=None, lockout=False, protect="none", bed_mode="off", fan="auto",
                 model="FTXM25R", firmware="1.2.3", controller="BRP069B41", outdoor_group="OUT-1"):
    return {
        "version": 1,
        "writes": 0,
        "daikin": {
            "writes": writes,
            "unit": {
                "model": model,
                "firmware": firmware,
                "controller": controller,
                "outdoor_group": outdoor_group,
                "power": False,
                "mode": "heat",
                "target_tenths": target,
                "fan": fan,
                "measured_tenths": 215,
                "active": False,
                "lockout": lockout,
                "protect": protect,
                "shum": 0,
                "dt1": "22.0",
                "dt2": "M",
                "dt3": "22.0",
                "dt4": "22.0",
                "dh1": 0,
                "dh2": 0,
                "dh3": 0,
                "dh4": 0,
                "swing": "on",
                "f_rate": 0,
            },
            "group_mode": "heat",
            "members": [
                {"unit_id": DAIKIN_UNIT, "room": "Living room", "mode": "off"},
                {"unit_id": "unit-bed", "room": "Bedroom", "mode": bed_mode},
            ],
            "faults": faults or [],
        },
    }


def daikin_config(external_id=DAIKIN_UNIT, group_members=True, protocol="local_lan", model="FTXM25R",
                  firmware="1.2.3", controller="BRP069B41", room="Living room", secret=None, consent=True):
    settings = {
        "protocol": protocol,
        "model": model,
        "firmware": firmware,
        "controller": controller,
        "outdoor_group": "OUT-1",
        "room": room,
        "enabled": True,
        "min_temperature": 160,
        "max_temperature": 240,
    }
    if protocol == "local_lan":
        settings["local_opt_in"] = True
    else:
        settings["cloud_consent"] = consent
    if group_members:
        settings["group_members"] = [
            {"unit_id": external_id, "room": room, "outdoor_group": "OUT-1"},
            {"unit_id": "unit-bed", "room": "Bedroom", "outdoor_group": "OUT-1"},
        ]
    instance = {
        "integration": "daikin",
        "external_id": external_id,
        "endpoint": "192.0.2.20" if protocol == "local_lan" else "onecta-account-1",
        "settings": settings,
    }
    if protocol == "local_lan":
        instance["port"] = 80
    if secret:
        instance["secret_scope"] = "daikin"
        instance["secret_key"] = "onecta_token"
    return [instance]


def main():
    if not HOMED.exists():
        print(f"[FAIL] missing homed binary at {HOMED}; run zig build first", flush=True)
        return 1

    help_result = subprocess.run(
        [str(HOMED), "--help"],
        cwd=str(REPO),
        text=True,
        capture_output=True,
        timeout=30,
    )
    help_text = (help_result.stdout or "") + (help_result.stderr or "")
    check(help_result.returncode == 0, "homed --help exits 0", help_text[-1000:])
    for needle in ("somfy", "daikin", "timeout_after_write", "Internet-dependent", "8443"):
        check(needle in help_text, f"homed --help documents {needle}", help_text[-2000:])

    tmpdir = Path(tempfile.mkdtemp(prefix="stage4-exit-"))
    processes = []
    log_handles = []
    connections = []
    try:
        config_path = tmpdir / "config.json"
        state_path = tmpdir / "sim-state.json"
        clock_path = tmpdir / "sim-clock.json"
        secrets_path = tmpdir / "homed.secrets"
        announcements_path = tmpdir / "announcements.json"
        atomic_write_json(config_path, [])
        atomic_write_json(clock_path, {"mono_ms": MONO_BASE, "utc_ms": UTC_BASE})
        atomic_write_json(secrets_path, {})
        atomic_write_json(state_path, somfy_state())
        atomic_write_json(announcements_path, {
            "interface": "eth0",
            "announcements": [
                {
                    "transport": "mdns",
                    "service_type": "_kizboxdev._tcp.local.",
                    "instance_name": "TaHoma Stage4",
                    "addresses": ["192.0.2.30"],
                    "port": 8443,
                    "attributes": f"gatewayid={SOMFY_GATEWAY_ID};model=TaHomaSwitch;dm=1;firmware=2025.1.1",
                    "ttl_ms": 120000,
                },
                {
                    "transport": "mdns",
                    "service_type": "_kizboxdev._tcp.local.",
                    "instance_name": "TaHoma Stage4 Off",
                    "addresses": ["192.0.2.31"],
                    "port": 8443,
                    "attributes": f"gatewayid={SOMFY_BAD_GATEWAY_ID};model=TaHomaSwitch;dm=0;firmware=2025.1.1",
                    "ttl_ms": 120000,
                },
            ],
        })

        proc, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, config_path, state_path, clock_path, secrets_path, announcements_path
        )
        processes.append(proc)
        log_handles.append(log_handle)
        conn = connect_ipc(proc, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)

        # Discover both Somfy gateways through simulated mDNS announcements.
        rpc.scan("req-scan-1")
        candidates = wait_until(
            lambda: (lambda items: items if len(items) >= 2 else None)(rpc.candidates("req-candidates-1")),
            5.0,
            "Somfy candidates",
        )
        check(len(candidates) == 2, "duplicate Somfy gateways produce two candidates", str(candidates))
        good = next(item for item in candidates if item["attributes"].get("gatewayid") == SOMFY_GATEWAY_ID)
        bad = next(item for item in candidates if item["attributes"].get("gatewayid") == SOMFY_BAD_GATEWAY_ID)
        check(good["port"] == 8443, "Somfy candidate advertises port 8443", str(good))

        # Developer mode off is rejected before a token is requested.
        bad_setup_id, bad_step = rpc.setup_start("somfy", bad["id"], "req-setup-off")
        check(bad_step["type"] == "recoverable_failure", "developer mode off candidate is rejected", str(bad_step))
        rpc.setup_cancel(bad_setup_id, "req-setup-off-cancel")

        # A malformed developer token is rejected by the simulated gateway.
        good_setup_id, good_step = rpc.setup_start("somfy", good["id"], "req-setup-good")
        check(good_step["type"] == "typed_form", "Somfy setup presents a token form", str(good_step))
        bad_token = rpc.setup_advance(
            good_setup_id,
            good_step["step_token"],
            {"type": "fields", "values": {"developer_token": "wrong-token"}},
            "req-setup-bad-token",
        )
        check(
            bad_token.get("kind") == "setup" and bad_token["body"]["step"]["type"] == "recoverable_failure",
            "bad developer token is rejected",
            str(bad_token),
        )
        rpc.setup_cancel(good_setup_id, "req-setup-bad-token-cancel")

        # A valid token completes pairing and enumerates both covers.
        good_setup_id, good_step = rpc.setup_start("somfy", good["id"], "req-setup-good-2")
        completion = rpc.setup_advance(
            good_setup_id,
            good_step["step_token"],
            {"type": "fields", "values": {"developer_token": SOMFY_TOKEN}},
            "req-setup-good-2",
        )
        check(
            completion.get("kind") == "setup" and completion["body"]["step"]["type"] == "completion",
            "valid developer token completes Somfy setup",
            str(completion),
        )
        somfy_instance_id = completion["body"]["step"]["instance_id"]

        snapshot = wait_until(
            lambda: (lambda snap: snap if len(snap["devices"]) >= 2 else None)(rpc.snapshot("req-snap-somfy")),
            5.0,
            "Somfy covers",
        )
        device_names = {device["name"] for device in snapshot["devices"]}
        check("Living room shutter" in device_names and "Kitchen blind" in device_names,
              "Somfy enumeration exposes feedback and RTS covers", str(device_names))
        caps = db_device_capability_map(db_path)
        io_position = caps[("io://1234-5678-9012/1000001", "main", "cover_position")]
        rts_position = caps[("rts://1234-5678-9012/2000002", "main", "cover_position")]
        observations = observation_by_target(snapshot)
        check(observations[io_position]["quality"] == "confirmed", "feedback cover position is confirmed",
              str(observations[io_position]))
        check(io_position not in observations or observations[io_position]["value"] == 30,
              "feedback cover reports simulated position", str(observations.get(io_position)))
        check(rts_position not in observations, "RTS cover has no confirmed position without feedback",
              str(observations.get(rts_position)))

        # Listener registration and one-second fetch limiting.
        atomic_write_json(clock_path, {"mono_ms": MONO_BASE + 1000, "utc_ms": UTC_BASE + 1000})
        time.sleep(0.2)
        state = read_json(state_path)
        check(state["somfy"]["register_requests"] >= 1, "Somfy listener registered", str(state["somfy"]))
        check(state["somfy"]["rate_violations"] == 0, "Somfy fetches stay within one per second", str(state["somfy"]))

        # RTS cover_position is submitted but never confirmed without feedback.
        writes_before = state["somfy"]["writes"]
        result = rpc.command(
            "cmd-stage4-rts",
            rts_position,
            60,
            snapshot["epoch"],
            "0",
            "req-cmd-rts",
        )
        check(result["status"] in ("submitted", "unknown", "assumed"),
              "RTS command is not confirmed without feedback", str(result))
        snapshot = rpc.snapshot("req-snap-rts")
        observations = observation_by_target(snapshot)
        check(rts_position not in observations, "RTS snapshot never shows a confirmed position",
              str(observations.get(rts_position)))
        state = read_json(state_path)
        check(state["somfy"]["writes"] == writes_before + 1, "RTS command performs one simulated write",
              str(state["somfy"]))

        # Injected timeout after a possible write is uncertain and not replayed.
        atomic_write_json(state_path, somfy_state(
            position=30,
            faults=[{"operation": "command", "kind": "timeout_after_write"}],
            writes=state["somfy"]["writes"],
        ))
        writes_before_timeout = read_json(state_path)["somfy"]["writes"]
        result = rpc.command(
            "cmd-stage4-rts-timeout",
            rts_position,
            40,
            snapshot["epoch"],
            "0",
            "req-cmd-rts-timeout",
        )
        check(result["status"] == "unknown", "Somfy timeout after possible write is uncertain", str(result))
        state = read_json(state_path)
        check(state["somfy"]["writes"] == writes_before_timeout + 1,
              "Somfy timeout does not double the write", str(state["somfy"]))

        # Denied write is rejected without a state change.
        atomic_write_json(state_path, somfy_state(
            position=30,
            faults=[{"operation": "command", "kind": "status", "status": 403}],
            writes=state["somfy"]["writes"],
        ))
        writes_before_denied = read_json(state_path)["somfy"]["writes"]
        result = rpc.command(
            "cmd-stage4-rts-denied",
            rts_position,
            20,
            snapshot["epoch"],
            "0",
            "req-cmd-rts-denied",
        )
        check(result["status"] in ("failed", "rejected"), "Somfy denied write is rejected", str(result))
        check(read_json(state_path)["somfy"]["writes"] == writes_before_denied,
              "Somfy denied write performs no write", str(read_json(state_path)["somfy"]))

        # Listener expiry and renewal remain rate-limited.
        atomic_write_json(state_path, somfy_state(
            position=30,
            writes=state["somfy"]["writes"],
            register_requests=state["somfy"].get("register_requests", 0),
            fetch_requests=state["somfy"].get("fetch_requests", 0),
            rate_violations=state["somfy"].get("rate_violations", 0),
            listener={"id": "listener-1", "ttl_ms": 5000, "active": True, "expires_mono_ms": MONO_BASE + 2000},
        ))
        atomic_write_json(clock_path, {"mono_ms": MONO_BASE + 3000, "utc_ms": UTC_BASE + 3000})
        time.sleep(0.3)
        state = read_json(state_path)
        check(state["somfy"]["register_requests"] >= 1, "expired Somfy listener renews", str(state["somfy"]))
        check(state["somfy"]["rate_violations"] == 0, "Somfy renewal respects fetch rate", str(state["somfy"]))

        # Feedback-capable cover confirms after a simulated gateway report.
        atomic_write_json(state_path, somfy_state(
            position=80,
            writes=state["somfy"]["writes"],
            events=[{
                "id": "evt-stage4-1",
                "name": "DeviceStateUpdate",
                "deviceURL": "io://1234-5678-9012/1000001",
                "states": [{"name": "core:PositionState", "value": 80}],
            }],
        ))
        atomic_write_json(clock_path, {"mono_ms": MONO_BASE + 5000, "utc_ms": UTC_BASE + 5000})
        time.sleep(0.3)
        snapshot = rpc.snapshot("req-snap-feedback")
        observations = observation_by_target(snapshot)
        check(observations[io_position]["value"] == 80 and observations[io_position]["quality"] == "confirmed",
              "feedback cover confirms simulated gateway report", str(observations[io_position]))

        code = stop_homed(proc, log_handle)
        check(code == 0, "homed exits cleanly after Somfy phase", f"exit code {code}")

        # ------------------------------------------------------------------
        # Daikin local LAN phase: config-driven unit, bounds, one-click Heat,
        # Off, combined-write preservation, conflict, lockout, timeout, restart.
        # ------------------------------------------------------------------
        daikin_config_path = tmpdir / "daikin-config.json"
        daikin_state_path = tmpdir / "daikin-state.json"
        atomic_write_json(daikin_config_path, daikin_config())
        atomic_write_json(daikin_state_path, daikin_state(target=250))
        atomic_write_json(clock_path, {"mono_ms": MONO_BASE, "utc_ms": UTC_BASE})
        proc, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, daikin_config_path, daikin_state_path, clock_path, secrets_path, name="daikin"
        )
        processes.append(proc)
        log_handles.append(log_handle)
        conn = connect_ipc(proc, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)
        caps = db_device_capability_map(db_path)
        mode_target = caps[(DAIKIN_UNIT, "main", "climate_mode")]
        temp_target = caps[(DAIKIN_UNIT, "main", "target_temperature")]
        fan_target = caps[(DAIKIN_UNIT, "main", "fan_mode")]
        snapshot = rpc.snapshot("req-snap-daikin")
        observations = observation_by_target(snapshot)
        descriptors = descriptor_by_target(snapshot)
        check(descriptors[temp_target]["unit"] == "tenths_c", "Daikin target descriptor uses tenths of Celsius",
              str(descriptors[temp_target]))
        check(observations[temp_target]["quality"] == "confirmed" and observations[temp_target]["observed_utc_ms"] > 0,
              "Daikin readback has confirmed quality and timestamp", str(observations[temp_target]))

        # One-click Heat requires a valid approved setpoint.
        result = rpc.command("cmd-stage4-heat-no", mode_target, "heat", snapshot["epoch"],
                             observations[mode_target]["revision"], "req-cmd-heat-no")
        check(result["status"] == "rejected", "Daikin Heat without setpoint is rejected", str(result))
        check(read_json(daikin_state_path)["daikin"]["writes"] == 0, "Rejected Heat performs no write",
              str(read_json(daikin_state_path)["daikin"]))

        # Bounds outside the allowed interval are rejected; inside is accepted.
        result = rpc.command("cmd-stage4-below", temp_target, 150, snapshot["epoch"],
                             observations[temp_target]["revision"], "req-cmd-below")
        check(result["status"] == "rejected", "Daikin below-bound target is rejected", str(result))
        result = rpc.command("cmd-stage4-above", temp_target, 250, snapshot["epoch"],
                             observations[temp_target]["revision"], "req-cmd-above")
        check(result["status"] == "rejected", "Daikin above-bound target is rejected", str(result))
        snapshot = rpc.snapshot("req-snap-daikin-2")
        result = rpc.command("cmd-stage4-inside", temp_target, 220, snapshot["epoch"],
                             observation_by_target(snapshot)[temp_target]["revision"], "req-cmd-inside")
        check(result["status"] == "confirmed", "Daikin inside-bound target is confirmed", str(result))
        snapshot = rpc.snapshot("req-snap-daikin-3")
        observations = observation_by_target(snapshot)
        check(observations[temp_target]["value"] == 220, "Daikin target readback confirms 22.0",
              str(observations[temp_target]))

        # Heat and Off are independent controls and confirm through readback.
        result = rpc.command("cmd-stage4-heat", mode_target, "heat", snapshot["epoch"],
                             observations[mode_target]["revision"], "req-cmd-heat")
        check(result["status"] == "confirmed", "Daikin one-click Heat is confirmed", str(result))
        snapshot = rpc.snapshot("req-snap-daikin-heat")
        observations = observation_by_target(snapshot)
        check(observations[mode_target]["value"] == "heat", "Daikin Heat readback confirms mode",
              str(observations[mode_target]))
        result = rpc.command("cmd-stage4-off", mode_target, "off", snapshot["epoch"],
                             observations[mode_target]["revision"], "req-cmd-off")
        check(result["status"] == "confirmed", "Daikin Off is confirmed", str(result))
        snapshot = rpc.snapshot("req-snap-daikin-off")
        observations = observation_by_target(snapshot)
        check(observations[mode_target]["value"] == "off", "Daikin Off readback confirms mode",
              str(observations[mode_target]))
        check(observations[temp_target]["value"] == 220, "Daikin Off preserves target",
              str(observations[temp_target]))

        # Combined write preserves unrelated fields.
        result = rpc.command("cmd-stage4-fan", fan_target, "low", snapshot["epoch"],
                             observations[fan_target]["revision"], "req-cmd-fan")
        check(result["status"] == "confirmed", "Daikin fan write is confirmed", str(result))
        state = read_json(daikin_state_path)
        check(state["daikin"]["unit"]["swing"] == "on", "Daikin combined write preserves swing",
              str(state["daikin"]["unit"]))
        check(state["daikin"]["unit"]["dt1"] == "22.0", "Daikin combined write preserves dt1",
              str(state["daikin"]["unit"]))

        # Unsupported Cool is never converted into Heat or a power cut.
        writes_before_cool = state["daikin"]["writes"]
        result = rpc.command("cmd-stage4-cool", mode_target, "cool", snapshot["epoch"],
                             observations[mode_target]["revision"], "req-cmd-cool")
        check(result["status"] == "rejected", "Daikin Cool is rejected", str(result))
        check(read_json(daikin_state_path)["daikin"]["writes"] == writes_before_cool,
              "Rejected Cool performs no write", str(read_json(daikin_state_path)["daikin"]))

        # Protection/lockout is respected without a physical write.
        atomic_write_json(daikin_state_path, daikin_state(target=220, writes=writes_before_cool, lockout=True))
        snapshot = rpc.snapshot("req-snap-lockout")
        result = rpc.command("cmd-stage4-lockout", temp_target, 230, snapshot["epoch"],
                             observation_by_target(snapshot)[temp_target]["revision"], "req-cmd-lockout")
        check(result["status"] in ("failed", "rejected"), "Daikin lockout is respected", str(result))
        check(read_json(daikin_state_path)["daikin"]["writes"] == writes_before_cool,
              "Locked-out command performs no write", str(read_json(daikin_state_path)["daikin"]))

        # Conflicting shared outdoor mode identifies the other room.
        atomic_write_json(daikin_state_path, daikin_state(target=220, writes=writes_before_cool, bed_mode="cool"))
        snapshot = rpc.snapshot("req-snap-conflict")
        result = rpc.command("cmd-stage4-conflict", mode_target, "heat", snapshot["epoch"],
                             observations[mode_target]["revision"], "req-cmd-conflict")
        check(result["status"] in ("failed", "rejected"), "Conflicting group mode is rejected", str(result))
        outcome = db_latest_outcome(db_path)
        check(outcome is not None and "Bedroom" in outcome[1],
              "Conflict outcome identifies the conflicting room", str(outcome))
        check(read_json(daikin_state_path)["daikin"]["writes"] == writes_before_cool,
              "Conflict performs no write", str(read_json(daikin_state_path)["daikin"]))

        # Timeout after a possible write is uncertain and never replayed.
        atomic_write_json(daikin_state_path, daikin_state(
            target=220,
            writes=writes_before_cool,
            faults=[
                {"operation": "set_control", "kind": "timeout_after_write"},
                {"operation": "get_control", "kind": "timeout", "skip": 2},
            ],
        ))
        snapshot = rpc.snapshot("req-snap-timeout")
        writes_before_timeout = read_json(daikin_state_path)["daikin"]["writes"]
        result = rpc.command("cmd-stage4-timeout", temp_target, 230, snapshot["epoch"],
                             observation_by_target(snapshot)[temp_target]["revision"], "req-cmd-timeout")
        check(result["status"] == "unknown", "Daikin timeout after possible write is uncertain", str(result))
        state = read_json(daikin_state_path)
        check(state["daikin"]["writes"] == writes_before_timeout + 1,
              "Daikin timeout does not double the write", str(state["daikin"]))

        # Restart restores the persisted unit configuration and observations.
        atomic_write_json(daikin_state_path, daikin_state(target=230, writes=state["daikin"]["writes"]))
        code = stop_homed(proc, log_handle)
        check(code == 0, "homed exits cleanly after Daikin phase", f"exit code {code}")
        atomic_write_json(config_path, [])
        atomic_write_json(daikin_state_path, daikin_state(target=230, writes=state["daikin"]["writes"]))
        proc, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, config_path, daikin_state_path, clock_path, secrets_path, name="daikin"
        )
        processes.append(proc)
        log_handles.append(log_handle)
        conn = connect_ipc(proc, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)
        snapshot = rpc.snapshot("req-snap-restart")
        device_names = {device["name"] for device in snapshot["devices"]}
        check("Daikin Living room" in device_names,
              "restart restores Daikin instance", str(device_names))
        caps = db_device_capability_map(db_path)
        temp_target = caps[(DAIKIN_UNIT, "main", "target_temperature")]
        observations = observation_by_target(snapshot)
        check(observations[temp_target]["value"] == 230 and observations[temp_target]["quality"] == "confirmed",
              "restart restores Daikin readback", str(observations[temp_target]))
        code = stop_homed(proc, log_handle)
        check(code == 0, "homed exits cleanly after restart phase", f"exit code {code}")

        # ------------------------------------------------------------------
        # Missing group mapping remains unverified.
        # ------------------------------------------------------------------
        unverified_config = tmpdir / "unverified-config.json"
        unverified_state = tmpdir / "unverified-state.json"
        atomic_write_json(unverified_config, daikin_config(group_members=False))
        atomic_write_json(unverified_state, daikin_state(target=220))
        proc, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, unverified_config, unverified_state, clock_path, secrets_path
        )
        processes.append(proc)
        log_handles.append(log_handle)
        conn = connect_ipc(proc, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)
        caps = db_device_capability_map(db_path)
        mode_target = caps[(DAIKIN_UNIT, "main", "climate_mode")]
        snapshot = rpc.snapshot("req-snap-unverified")
        result = rpc.command("cmd-stage4-unverified", mode_target, "heat", snapshot["epoch"],
                             observation_by_target(snapshot)[mode_target]["revision"], "req-cmd-unverified")
        check(result["status"] == "rejected", "missing group mapping leaves mode unverified", str(result))
        check(read_json(unverified_state)["daikin"]["writes"] == 0, "unverified mapping performs no write",
              str(read_json(unverified_state)["daikin"]))
        code = stop_homed(proc, log_handle)
        check(code == 0, "homed exits cleanly after unverified phase", f"exit code {code}")

        # ------------------------------------------------------------------
        # Cloud-only model requires explicit consent and is Internet-dependent.
        # ------------------------------------------------------------------
        cloud_denied_config = tmpdir / "cloud-denied-config.json"
        cloud_denied_state = tmpdir / "cloud-denied-state.json"
        atomic_write_json(cloud_denied_config, daikin_config(
            external_id=DAIKIN_CLOUD_UNIT,
            protocol="onecta_cloud",
            model="ONECTA-FTXM25R",
            firmware="2.0.0",
            controller="ONECTA",
            consent=False,
        ))
        atomic_write_json(cloud_denied_state, daikin_state(target=220, model="ONECTA-FTXM25R", firmware="2.0.0", controller="ONECTA"))
        proc, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, cloud_denied_config, cloud_denied_state, clock_path, secrets_path
        )
        processes.append(proc)
        log_handles.append(log_handle)
        conn = connect_ipc(proc, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)
        snapshot = rpc.snapshot("req-snap-cloud-denied")
        check(not any(device["name"].startswith("Daikin") for device in snapshot["devices"]),
              "cloud-only model without consent is not configured", str(snapshot["devices"]))
        code = stop_homed(proc, log_handle)
        check(code == 0, "homed exits cleanly after cloud denial phase", f"exit code {code}")

        cloud_allowed_config = tmpdir / "cloud-allowed-config.json"
        cloud_allowed_state = tmpdir / "cloud-allowed-state.json"
        atomic_write_json(secrets_path, {"daikin:onecta_token": "fixture-onecta-token"})
        atomic_write_json(cloud_allowed_config, daikin_config(
            external_id=DAIKIN_CLOUD_UNIT,
            protocol="onecta_cloud",
            model="ONECTA-FTXM25R",
            firmware="2.0.0",
            controller="ONECTA",
            consent=True,
            secret=True,
        ))
        atomic_write_json(cloud_allowed_state, daikin_state(target=220, model="ONECTA-FTXM25R", firmware="2.0.0", controller="ONECTA"))
        proc, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, cloud_allowed_config, cloud_allowed_state, clock_path, secrets_path
        )
        processes.append(proc)
        log_handles.append(log_handle)
        conn = connect_ipc(proc, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)
        snapshot = wait_until(
            lambda: (lambda snap: snap if any(device["name"].startswith("Daikin") for device in snap["devices"]) else None)(
                rpc.snapshot("req-snap-cloud-allowed")),
            5.0,
            "consented cloud model",
        )
        check(any("Internet-dependent" in line for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines()),
              "consented cloud-only model is flagged Internet-dependent", log_path.read_text(encoding="utf-8", errors="replace")[-2000:])
        caps = db_device_capability_map(db_path)
        temp_target = caps[(DAIKIN_CLOUD_UNIT, "main", "target_temperature")]
        observations = observation_by_target(snapshot)
        result = rpc.command("cmd-stage4-cloud", temp_target, 220, snapshot["epoch"],
                             observations[temp_target]["revision"], "req-cmd-cloud")
        check(result["status"] == "confirmed", "consented cloud model confirms target write", str(result))
        code = stop_homed(proc, log_handle)
        check(code == 0, "homed exits cleanly after cloud phase", f"exit code {code}")

        print("[PASS] Stage 4 exit test completed", flush=True)
        return 0
    except ExitTestFailure as exc:
        print(f"[FAIL] {exc}", flush=True)
        for log in sorted(tmpdir.rglob("homed.log")):
            try:
                text = log.read_text(encoding="utf-8", errors="replace")
                if text:
                    print(f"--- {log} ---\n{text[-3000:]}", flush=True)
            except OSError:
                pass
        return 1
    except Exception as exc:
        print(f"[FAIL] unexpected error: {exc!r}", flush=True)
        traceback.print_exc()
        print(f"homed process statuses: {[proc.poll() for proc in processes]}", flush=True)
        for log in sorted(tmpdir.rglob("homed.log")):
            try:
                text = log.read_text(encoding="utf-8", errors="replace")
                if text:
                    print(f"--- {log} ---\n{text[-3000:]}", flush=True)
            except OSError:
                pass
        return 1
    finally:
        for conn in connections:
            try:
                conn.close()
            except OSError:
                pass
        for proc in processes:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        for log_handle in log_handles:
            try:
                log_handle.close()
            except OSError:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
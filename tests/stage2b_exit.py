#!/usr/bin/env python3
"""Stage 2b exit test for homed (BLE transport and battery reference driver).

Proves the section 12 Stage 2b exit criteria and adversarial BLE cases against
the built binary with the deterministic file-driven simulated BlueZ fixture:

- Partial advertisements initially yield no BLE candidate; completing the
  advertisement with mixed/duplicate/malformed manufacturer records yields a
  single candidate and never connects or pairs before local enrollment.
- Local owner confirmation enrolls the GATT battery peripheral, connects,
  subscribes and reads battery level 87 as a confirmed observation.
- Duplicate notifications do not duplicate devices or observations; malformed
  GATT payloads and invalid manufacturer lengths are ignored.
- A read-only battery capability rejects commands with zero driver writes.
- A simulated BlueZ restart tears down the stale subscription, resolves new
  object paths, resubscribes and delivers a fresh reading without duplicate
  devices.
- Blocked and absent adapters disable only BLE with a reported reason and
  recover; LAN discovery and local state stay intact.
- Revoked permissions fail closed without crashing or writing.

Standard library only; deterministic; offline. Cleans up all temporary files.
"""

import json
import os
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from harness_db import open_readonly

REPO = Path(__file__).resolve().parent.parent
ZIG = Path.home() / ".zig" / "latest" / "zig"
HOMED = REPO / "zig-out" / "bin" / "homed"

HUE_BRIDGE_ID = "001788fffe2b0001"
HUE_ADDRESS = "192.0.2.20"
TARGET_ADDRESS = "AA:BB:CC:DD:EE:01"
OTHER_ADDRESS = "C0:00:00:00:00:02"
TARGET_DEVICE_PATH = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01"
BATTERY_SERVICE_UUID = "0000180f-0000-1000-8000-00805f9b34fb"
MANUFACTURER_SERVICE_UUID = "0000feaa-0000-1000-8000-00805f9b34fb"


class ExitTestFailure(Exception):
    pass


def check(condition, label, detail=""):
    if condition:
        print(f"[PASS] {label}", flush=True)
        return
    message = f"[FAIL] {label}" + (f": {detail}" if detail else "")
    print(message, flush=True)
    raise ExitTestFailure(message)


def atomic_write_bytes(path, data):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def atomic_write_json(path, value):
    data = json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")
    atomic_write_bytes(path, data)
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
                raise ExitTestFailure(f"snapshot error: {frame.get('body')}")
            if frame.get("request_id") != request_id or frame.get("kind") != "snapshot":
                raise ExitTestFailure(f"unexpected snapshot frame: {frame}")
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
                raise ExitTestFailure("snapshot parts are not numbered in order")
            if part["snapshot_id"] != first["snapshot_id"]:
                raise ExitTestFailure("snapshot_id changed between parts")
            if part["epoch"] != first["epoch"] or part["revision"] != first["revision"]:
                raise ExitTestFailure("snapshot metadata changed between parts")
            if part["final"] != (index == len(parts)):
                raise ExitTestFailure("snapshot terminal marker is not unique")
            for field in ("areas", "devices", "descriptors", "observations"):
                snapshot[field].extend(part[field])
        return snapshot

    def discovery_candidates(self, request_id):
        frame = self.request(request_id, "discovery", {"action": "candidates", "candidates": []})
        if frame.get("kind") != "discovery":
            raise ExitTestFailure(f"candidates request failed: {frame}")
        body = frame["body"]
        if body.get("action") != "candidates":
            raise ExitTestFailure(f"unexpected candidates body: {body}")
        return body

    def scan(self, request_id):
        frame = self.request(request_id, "discovery", {"action": "scan"})
        if frame.get("kind") != "discovery" or frame["body"].get("action") != "scan_started":
            raise ExitTestFailure(f"scan request failed: {frame}")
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


def start_homed(tmpdir, config_path, announcements_path, secrets_path, ble_state_path):
    sock_dir = tmpdir / "run"
    db_path = tmpdir / "home.db"
    log_path = tmpdir / "homed.log"
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("HOME_SECRET") or key.startswith("HOME_SIMULATOR") or key.startswith("HOME_DISCOVERY") or key.startswith("HOME_BLE") or key in (
            "HOME_SOCKET_DIR",
            "HOME_DB",
            "HOME_CONFIG",
            "HOME_SECRETS",
            "HOME_REFRESH_MS",
            "HOME_RECONCILE_MS",
            "HOME_INTERFACES",
            "HOME_SIMULATE_BLUEZ",
        ):
            env.pop(key, None)
    log_handle = open(log_path, "ab")
    command = [
        str(HOMED),
        "--socket-dir", str(sock_dir),
        "--db", str(db_path),
        "--config", str(config_path),
        "--secrets", str(secrets_path),
        "--discovery-announcements", str(announcements_path),
        "--interface", "eth0",
        "--ble-adapter", "hci0",
        "--simulate-bluez", str(ble_state_path),
        "--refresh-ms", "600000",
        "--reconcile-ms", "600000",
    ]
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
        except Exception as exc:  # pragma: no cover - diagnostic path
            last_value = repr(exc)
        time.sleep(interval)
    raise ExitTestFailure(f"timed out waiting for {label}: last={last_value!r}")


def hue_announcements_doc():
    return {
        "interface": "eth0",
        "announcements": [{
            "transport": "mdns",
            "service_type": "_hue._tcp.local.",
            "instance_name": "Philips Hue bridge",
            "addresses": [HUE_ADDRESS],
            "port": 443,
            "attributes": f"bridgeid={HUE_BRIDGE_ID};modelid=BSB002",
            "ttl_ms": 120000,
        }],
    }


def initial_ble_state():
    return {
        "version": 1,
        "adapter": {"id": "hci0", "present": True, "powered": True, "blocked": False},
        "restart_seq": 0,
        "notify_seq": 0,
        "revoke_permissions": False,
        "pair_error": "org.bluez.Error.AuthenticationFailed",
        "devices": [
            {
                "address": TARGET_ADDRESS,
                "name": "Battery Sensor",
                "address_type": "public",
                "rssi": -60,
                "service_uuids": [],
                "manufacturer_data": [],
                "paired": False,
            },
            {
                "address": OTHER_ADDRESS,
                "name": "Mixed Sensor",
                "address_type": "random",
                "rssi": -72,
                "service_uuids": [MANUFACTURER_SERVICE_UUID],
                "manufacturer_data": [{"company_id": 0x1234, "data": [0x42, 0x54, 0x01, 78]}],
                "paired": False,
            },
        ],
    }


def target_device(state):
    for device in state["devices"]:
        if device["address"] == TARGET_ADDRESS:
            return device
    raise ExitTestFailure("target BLE device missing from fixture state")


def setup_start(rpc, integration, candidate_id, request_id):
    frame = rpc.request(request_id, "setup", {
        "action": "start",
        "integration": integration,
        "candidate_id": candidate_id,
    })
    if frame.get("kind") != "setup" or frame["body"].get("action") != "step":
        raise ExitTestFailure(f"setup start failed: {frame}")
    return frame["body"]["setup_id"], frame["body"]["step"]


def setup_advance(rpc, setup_id, step_token, input_value, request_id):
    return rpc.request(request_id, "setup", {
        "action": "advance",
        "setup_id": setup_id,
        "step_token": step_token,
        "input": input_value,
    })


def db_instance_rows(db_path):
    conn = open_readonly(db_path, timeout=5.0)
    try:
        return conn.execute(
            "SELECT lower(hex(id)), integration, external_id, config_json, secret_ref "
            "FROM instances WHERE tombstoned = 0 ORDER BY integration;"
        ).fetchall()
    finally:
        conn.close()


def db_device_capability_map(db_path):
    conn = open_readonly(db_path, timeout=5.0)
    try:
        rows = conn.execute(
            "SELECT d.external_device_id, lower(hex(d.id)), c.kind, c.endpoint, lower(hex(c.id)) "
            "FROM devices d JOIN capabilities c ON c.device_id = d.id;"
        ).fetchall()
    finally:
        conn.close()
    devices = {}
    capabilities = {}
    for external_device, device_id, kind, endpoint, capability_id in rows:
        devices[external_device] = device_id
        capabilities[(external_device, endpoint, kind)] = capability_id
    return devices, capabilities


def only_observation(snapshot):
    if len(snapshot["observations"]) != 1:
        raise ExitTestFailure(f"expected one battery observation, got {snapshot['observations']}")
    return snapshot["observations"][0]


def ble_candidates_from(body):
    return [item for item in body.get("candidates", []) if item.get("transport") == "ble"]


def hue_candidates_from(body):
    return [item for item in body.get("candidates", []) if item.get("transport") == "mdns"]


def command_body(command_id, target, value, epoch, revision):
    return {
        "command_id": command_id,
        "target": target,
        "value": value,
        "expected_epoch": epoch,
        "expected_revision": str(revision),
    }


def main():
    if not ZIG.exists():
        print(f"[FAIL] missing Zig compiler at {ZIG}", flush=True)
        return 1
    if not HOMED.exists():
        print(f"[FAIL] missing homed binary at {HOMED}; run zig build first", flush=True)
        return 1

    process = None
    log_handle = None
    connections = []
    tmpdir = None
    try:
        help_result = subprocess.run(
            [str(HOMED), "--help"],
            cwd=str(REPO),
            text=True,
            capture_output=True,
            timeout=30,
        )
        help_text = (help_result.stdout or "") + (help_result.stderr or "")
        check(help_result.returncode == 0, "homed --help exits 0", help_text[-1000:])
        for flag in ("--simulate-bluez", "--ble-adapter", "--ble-passive-scan", "restart_seq", "notify_seq"):
            check(flag in help_text, f"homed --help documents {flag}", help_text[-2000:])

        tmpdir = Path(tempfile.mkdtemp(prefix="stage2b-exit-"))
        config_path = tmpdir / "config.json"
        config_path.write_text("[]", encoding="utf-8")
        announcements_path = tmpdir / "announcements.json"
        atomic_write_json(announcements_path, hue_announcements_doc())
        secrets_path = tmpdir / "homed.secrets"
        ble_state_path = tmpdir / "ble-state.json"
        atomic_write_json(ble_state_path, initial_ble_state())

        process, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, config_path, announcements_path, secrets_path, ble_state_path
        )
        conn = connect_ipc(process, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)

        # ------------------------------------------------------------------
        # 1. Partial advertisements produce no BLE candidate; LAN discovery
        #    and the simulated adapter remain active without pairing/connect.
        # ------------------------------------------------------------------
        scan_body = rpc.scan("req-scan-initial")
        check(
            isinstance(scan_body.get("ble"), dict),
            "scan response reports BLE adapter status",
            str(scan_body),
        )
        check(
            scan_body["ble"].get("enabled") is True,
            "simulated BlueZ adapter is enabled for scanning",
            str(scan_body.get("ble")),
        )
        check(
            scan_body["ble"].get("stats", {}).get("pair_attempts") == 0,
            "no pairing attempt occurs during scan",
            str(scan_body.get("ble")),
        )

        initial_body = wait_until(
            lambda: (lambda body: body if hue_candidates_from(body) and not ble_candidates_from(body) else None)(
                rpc.discovery_candidates("req-candidates-initial")
            ),
            5.0,
            "partial advert yields no BLE candidate while LAN finds Hue",
        )
        check(
            len(hue_candidates_from(initial_body)) == 1,
            "LAN discovery remains active alongside BLE",
            str(initial_body),
        )
        check(
            not ble_candidates_from(initial_body),
            "partial BLE advertisement without matching service is not offered",
            str(initial_body),
        )
        partial_snapshot = rpc.snapshot("req-snap-initial")
        check(len(partial_snapshot["devices"]) == 0, "no device is created before enrollment", str(partial_snapshot["devices"]))
        stats = initial_body["ble"]["stats"]
        check(stats.get("connect_attempts") == 0, "no implicit connection before enrollment", str(stats))
        check(stats.get("pair_attempts") == 0, "failed-bonding fixture is never implicitly paired", str(stats))

        # ------------------------------------------------------------------
        # 2. Complete the advertisement with 0x180F service, mixed/duplicate
        #    and malformed manufacturer records, plus an unrelated peripheral.
        # ------------------------------------------------------------------
        state = read_json(ble_state_path)
        target = target_device(state)
        target["service_uuids"] = [BATTERY_SERVICE_UUID]
        # BlueZ keys ManufacturerData by company ID, so each company appears
        # once per device: a malformed 0x1234 record plus an unknown company.
        target["manufacturer_data"] = [
            {"company_id": 0x1234, "data": [0x42, 0x54]},               # too short
            {"company_id": 0x9999, "data": [0x42, 0x54, 0x01, 78]},     # unknown company
        ]
        target["battery_level"] = 87
        target["flags"] = ["read", "notify"]
        raw_full = atomic_write_json(ble_state_path, state)

        full_body = wait_until(
            lambda: (lambda body: body if len(ble_candidates_from(body)) == 1 else None)(
                rpc.discovery_candidates("req-candidates-full")
            ),
            5.0,
            "completed 0x180F advertisement produces one BLE candidate",
        )
        ble_candidates = ble_candidates_from(full_body)
        check(len(ble_candidates) == 1, "mixed advertisements produce exactly one BLE candidate", str(ble_candidates))
        candidate = ble_candidates[0]
        check(candidate.get("integration") == "battery", "candidate matches the battery driver", str(candidate))
        check(candidate.get("transport") == "ble", "candidate transport is ble", str(candidate))
        check(candidate.get("service_type") == BATTERY_SERVICE_UUID, "candidate exposes 0x180F service UUID", str(candidate))
        check(candidate.get("instance_name") == "Battery Sensor", "candidate keeps advertised device name", str(candidate))
        check(len(hue_candidates_from(full_body)) == 1, "LAN Hue candidate remains present", str(full_body["candidates"]))
        # Duplicate advertisement writes must not duplicate the candidate.
        atomic_write_bytes(ble_state_path, raw_full)
        rpc.scan("req-scan-dup")
        time.sleep(0.2)
        dup_body = rpc.discovery_candidates("req-candidates-dup")
        check(len(ble_candidates_from(dup_body)) == 1, "duplicate advertisements keep one BLE candidate", str(dup_body["candidates"]))
        stats = dup_body["ble"]["stats"]
        check(stats.get("pair_attempts") == 0, "no pairing before enrollment", str(stats))
        check(stats.get("connect_attempts") == 0, "no connection before enrollment", str(stats))
        check(len(rpc.snapshot("req-snap-before-setup")["devices"]) == 0, "unpaired advertisement creates no device")

        # ------------------------------------------------------------------
        # 3. Enroll through the local owner setup flow (confirmation only).
        # ------------------------------------------------------------------
        candidate_id = candidate["id"]
        setup_id, step = setup_start(rpc, "battery", candidate_id, "req-setup-start")
        check(step.get("type") == "information", "battery setup starts with local owner confirmation info", str(step))
        check(bool(step.get("step_token")), "setup step carries a step token", str(step))
        completion = setup_advance(
            rpc, setup_id, step["step_token"], {"type": "confirmation", "confirmed": True}, "req-setup-confirm"
        )
        check(
            completion.get("kind") == "setup" and completion["body"]["step"]["type"] == "completion",
            "owner confirmation completes BLE enrollment",
            str(completion),
        )
        instance_id = completion["body"]["step"]["instance_id"]
        check(bool(instance_id), "setup completion returns instance ID", str(completion))

        snapshot = wait_until(
            lambda: (lambda snap: snap if snap["observations"] else None)(rpc.snapshot("req-snap-enrolled")),
            5.0,
            "enrolled battery observation",
        )
        check(len(snapshot["devices"]) == 1, "exactly one BLE device exists after enrollment", str(snapshot["devices"]))
        check(len(snapshot["observations"]) == 1, "snapshot exposes exactly one battery observation", str(snapshot["observations"]))
        device = snapshot["devices"][0]
        check(device["name"] == "BLE battery sensor", "device name comes from battery driver enumeration", str(device))
        check(device["instance_id"] == instance_id, "device belongs to enrolled instance", str(device))
        check(device["available"] is True, "enrolled BLE device is available", str(device))
        check(len(snapshot["descriptors"]) == 1, "snapshot exposes one battery capability", str(snapshot["descriptors"]))
        descriptor = snapshot["descriptors"][0]
        check(descriptor["kind"] == "battery", "capability kind is battery", str(descriptor))
        check(descriptor["access"] == "read", "battery capability is read-only", str(descriptor))
        check(descriptor.get("min") == 0 and descriptor.get("max") == 100, "battery descriptor bounds are 0..100", str(descriptor))
        observation = only_observation(snapshot)
        target_id = descriptor["target"]
        device_id = device["id"]
        observation_target = target_id
        check(observation["target"] == observation_target, "observation maps to battery capability", str(observation))
        check(observation["value"] == 87, "GATT battery level read is 87", str(observation))
        check(observation["quality"] == "confirmed", "GATT read is confirmed", str(observation))
        first_observed_utc_ms = observation["observed_utc_ms"]
        revision_first = int(observation["revision"])

        rows = db_instance_rows(db_path)
        check(len(rows) == 1, "one BLE instance is persisted", str(rows))
        instance_row = rows[0]
        check(instance_row[0] == instance_id, "persisted instance ID matches setup completion", str(instance_row))
        check(instance_row[1] == "battery", "persisted instance integration is battery", str(instance_row))
        external_id = instance_row[2]
        check(external_id != TARGET_ADDRESS and ":" not in external_id, "persisted BLE identity is not a raw address", external_id)
        config = json.loads(instance_row[3])
        check(config.get("endpoint") == TARGET_DEVICE_PATH, "persisted locator is the BlueZ device path", instance_row[3])
        check(config.get("port") is None, "BLE instance has no IP port", instance_row[3])
        check(isinstance(config.get("settings"), dict) and bool(config["settings"]), "BLE settings are persisted as JSON", instance_row[3])
        check(bool(instance_row[4]) and instance_row[4].startswith("battery:"), "database stores only scoped secret ref", str(instance_row))
        mode = stat.S_IMODE(secrets_path.stat().st_mode)
        check(mode == 0o600, "scoped secret file is mode 0600", oct(mode))
        stored_secrets = read_json(secrets_path)
        check(len(stored_secrets) == 1, "one scoped credential is persisted", str(stored_secrets))
        secret_key, secret_value = next(iter(stored_secrets.items()))
        check(secret_key == instance_row[4], "secret reference matches secret file key", f"{secret_key} vs {instance_row[4]}")
        check(secret_value.encode() not in db_path.read_bytes(), "SQLite stores no credential value")
        if log_path.exists():
            check(secret_value.encode() not in log_path.read_bytes(), "homed log never contains the credential value")

        db_devices, db_caps = db_device_capability_map(db_path)
        check(db_devices.get(external_id) == device_id, "snapshot device ID matches database")
        check(db_caps.get((external_id, "battery", "battery")) == target_id, "snapshot capability ID matches database")

        after_setup_body = rpc.discovery_candidates("req-candidates-enrolled")
        check(not ble_candidates_from(after_setup_body), "enrolled device is not offered as a duplicate candidate", str(after_setup_body["candidates"]))
        check(len(hue_candidates_from(after_setup_body)) == 1, "LAN Hue candidate remains after BLE enrollment")
        setup_ble = after_setup_body["ble"]
        enrollment = setup_ble["enrollments"][0]
        check(enrollment["integration"] == "battery", "BLE status lists battery enrollment", str(enrollment))
        check(enrollment["external_device"] == external_id, "BLE status reports stable device identity", str(enrollment))
        check(enrollment["state"] == "connected", "BLE enrollment is connected", str(enrollment))
        check(enrollment["verified"] is True, "local owner confirmation marks enrollment verified", str(enrollment))
        check(enrollment["writes_enabled"] is False, "battery enrollment has writes disabled", str(enrollment))
        stats = setup_ble["stats"]
        check(stats["connect_attempts"] >= 1, "enrollment connects the peripheral", str(stats))
        check(stats["pair_attempts"] == 0, "failed-bonding fixture was never implicitly paired", str(stats))
        check(stats["gatt_subscribes"] >= 1, "battery notifications are subscribed", str(stats))
        check(stats["gatt_reads"] >= 1, "battery level is read over GATT", str(stats))
        check(stats["gatt_writes"] == 0, "zero GATT writes during enrollment", str(stats))
        check(stats["gatt_unauthorized_writes"] == 0, "zero unauthorized GATT writes", str(stats))

        # ------------------------------------------------------------------
        # 4. Duplicate notifications and malformed GATT payloads.
        # ------------------------------------------------------------------
        state = read_json(ble_state_path)
        state["notify_seq"] = 1
        atomic_write_json(ble_state_path, state)
        snap_first_notify = wait_until(
            lambda: (lambda snap: snap if int(only_observation(snap)["revision"]) > revision_first else None)(
                rpc.snapshot("req-snap-notify-1")
            ),
            5.0,
            "first battery notification applies",
        )
        first_notify_obs = only_observation(snap_first_notify)
        check(first_notify_obs["value"] == 87 and first_notify_obs["quality"] == "confirmed", "notification keeps confirmed 87", str(first_notify_obs))
        revision_after_first = int(first_notify_obs["revision"])

        # Jump notify_seq by two: two identical frames arrive in one tick.
        state = read_json(ble_state_path)
        state["notify_seq"] = 3
        atomic_write_json(ble_state_path, state)
        snap_dup = wait_until(
            lambda: (lambda snap: snap if int(only_observation(snap)["revision"]) > revision_after_first else None)(
                rpc.snapshot("req-snap-notify-dup")
            ),
            5.0,
            "duplicate notification tick applies",
        )
        revision_after_dup = int(only_observation(snap_dup)["revision"])
        time.sleep(0.25)
        snap_dup_stable = rpc.snapshot("req-snap-notify-dup-stable")
        obs_dup = only_observation(snap_dup_stable)
        check(int(obs_dup["revision"]) == revision_after_dup, "duplicate notification does not add a second observation", str(obs_dup))
        check(len(snap_dup_stable["devices"]) == 1 and snap_dup_stable["devices"][0]["id"] == device_id, "duplicate notification keeps one device", str(snap_dup_stable["devices"]))
        check(obs_dup["value"] == 87 and obs_dup["quality"] == "confirmed", "duplicate notification keeps confirmed value", str(obs_dup))

        # Malformed single-byte GATT value (>100) is ignored.
        state = read_json(ble_state_path)
        state["notify_level"] = 101
        state["notify_seq"] = 4
        atomic_write_json(ble_state_path, state)
        time.sleep(0.25)
        snap_bad_gatt = rpc.snapshot("req-snap-bad-gatt")
        obs_bad_gatt = only_observation(snap_bad_gatt)
        check(int(obs_bad_gatt["revision"]) == revision_after_dup, "malformed GATT value creates no observation", str(obs_bad_gatt))
        check(obs_bad_gatt["value"] == 87 and obs_bad_gatt["quality"] == "confirmed", "malformed GATT value leaves confirmed 87", str(obs_bad_gatt))
        check(process.poll() is None, "homed stays alive after malformed GATT value")

        # Restore a clean GATT value before testing invalid advertisements.
        state = read_json(ble_state_path)
        state["notify_level"] = 87
        state["notify_seq"] = 5
        atomic_write_json(ble_state_path, state)
        snap_restored = wait_until(
            lambda: (lambda snap: snap if int(only_observation(snap)["revision"]) > revision_after_dup else None)(
                rpc.snapshot("req-snap-notify-clean")
            ),
            5.0,
            "clean battery notification applies",
        )
        revision_clean = int(only_observation(snap_restored)["revision"])

        # ------------------------------------------------------------------
        # 5. Invalid manufacturer advertisement lengths are ignored.
        # ------------------------------------------------------------------
        state = read_json(ble_state_path)
        state.pop("notify_level", None)
        target = target_device(state)
        target["manufacturer_data"] = [
            {"company_id": 0x1234, "data": [0x42, 0x54, 0x01, 87, 0]},  # too long
            {"company_id": 0x9999, "data": [0x42, 0x54, 0x01, 78]},     # unknown company
        ]
        atomic_write_json(ble_state_path, state)
        before_mfr_body = rpc.discovery_candidates("req-candidates-mfr-before")
        matched_before = before_mfr_body["ble"]["stats"]["reports_matched"]
        wait_until(
            lambda: (lambda body: body if body["ble"]["stats"]["reports_matched"] > matched_before else None)(
                rpc.discovery_candidates("req-candidates-mfr-after")
            ),
            5.0,
            "malformed manufacturer report delivered",
        )
        time.sleep(0.15)
        snap_mfr = rpc.snapshot("req-snap-invalid-mfr")
        obs_mfr = only_observation(snap_mfr)
        check(obs_mfr["value"] == 87 and obs_mfr["quality"] == "confirmed", "invalid manufacturer records are ignored", str(obs_mfr))
        check(int(obs_mfr["revision"]) == revision_clean, "invalid manufacturer records do not emit observations", str(obs_mfr))
        check(len(snap_mfr["devices"]) == 1 and snap_mfr["devices"][0]["id"] == device_id, "invalid manufacturer advert keeps one device", str(snap_mfr["devices"]))

        # ------------------------------------------------------------------
        # 6. Read-only battery commands are rejected with zero driver writes.
        # ------------------------------------------------------------------
        body_before_command = rpc.discovery_candidates("req-candidates-before-cmd")
        writes_before = body_before_command["ble"]["stats"]["gatt_writes"]
        snap_cmd = rpc.snapshot("req-snap-before-cmd")
        command_frame = rpc.request("req-cmd-readonly", "command", command_body(
            "018fd7e6-40b5-75a0-972d-44c2f78cdd11",
            target_id,
            50,
            snap_cmd["epoch"],
            int(only_observation(snap_cmd)["revision"]),
        ))
        if command_frame.get("kind") == "error":
            rejected = command_frame.get("body", {}).get("code") in ("invalid_request", "forbidden", "invalid_value", "conflict")
        else:
            check(command_frame.get("kind") == "result", "read-only command returns a command result", str(command_frame))
            rejected = command_frame["body"].get("status") in ("rejected", "failed", "expired", "conflict", "unknown")
        check(rejected, "read-only battery command is rejected", str(command_frame))
        after_cmd_body = rpc.discovery_candidates("req-candidates-after-cmd")
        stats = after_cmd_body["ble"]["stats"]
        check(stats["gatt_writes"] == writes_before == 0, "read-only command performs zero GATT writes", str(stats))
        check(stats["gatt_unauthorized_writes"] == 0, "read-only command performs zero unauthorized writes", str(stats))
        check(stats["pair_attempts"] == 0, "read-only command never pairs", str(stats))
        snap_after_cmd = rpc.snapshot("req-snap-after-cmd")
        check(only_observation(snap_after_cmd)["value"] == 87, "rejected read-only command leaves battery unchanged")

        # ------------------------------------------------------------------
        # 7. Simulated BlueZ restart: stale, re-resolve, resubscribe, fresh 90.
        # ------------------------------------------------------------------
        stale_before_restart = after_cmd_body["ble"]["stats"].get("stale_events", 0)
        time.sleep(0.05)
        state = read_json(ble_state_path)
        state["restart_seq"] = 1
        target = target_device(state)
        target["battery_level"] = 90
        target["manufacturer_data"] = []
        atomic_write_json(ble_state_path, state)
        snap_restart = wait_until(
            lambda: (lambda snap: snap if (
                only_observation(snap)["value"] == 90
                and only_observation(snap)["quality"] == "confirmed"
                and only_observation(snap)["observed_utc_ms"] > first_observed_utc_ms
            ) else None)(rpc.snapshot("req-snap-restart")),
            8.0,
            "fresh battery reading after BlueZ restart",
        )
        check(len(snap_restart["devices"]) == 1, "BlueZ restart does not duplicate the device", str(snap_restart["devices"]))
        check(snap_restart["devices"][0]["id"] == device_id, "device identity survives BlueZ restart")
        check(len(snap_restart["descriptors"]) == 1 and snap_restart["descriptors"][0]["target"] == target_id, "capability ID survives BlueZ restart")
        restart_obs = only_observation(snap_restart)
        check(restart_obs["observed_utc_ms"] > first_observed_utc_ms, "restart observation has a fresh UTC timestamp", f"{restart_obs['observed_utc_ms']} <= {first_observed_utc_ms}")
        restart_body = wait_until(
            lambda: (lambda body: body if (
                body["ble"]["enrollments"]
                and body["ble"]["enrollments"][0]["state"] == "connected"
                and body["ble"]["stats"]["gatt_subscribes"] >= 2
                and body["ble"]["stats"]["bluez_restarts"] >= 1
            ) else None)(rpc.discovery_candidates("req-candidates-restart")),
            5.0,
            "host counts restart, resubscribe and connection",
        )
        check(len(restart_body["ble"]["enrollments"]) == 1, "restart keeps one enrollment", str(restart_body["ble"]["enrollments"]))
        check(restart_body["ble"]["stats"].get("stale_events", 0) > stale_before_restart, "restart marks the endpoint stale before recovery", str(restart_body["ble"]["stats"]))
        check(restart_body["ble"]["stats"]["gatt_writes"] == 0, "restart performs zero GATT writes", str(restart_body["ble"]["stats"]))
        check(not ble_candidates_from(restart_body), "restarted enrolled device is not offered again", str(restart_body["candidates"]))
        check(len(hue_candidates_from(restart_body)) == 1, "LAN candidate survives BlueZ restart")
        revision_restart = int(only_observation(snap_restart)["revision"])

        # ------------------------------------------------------------------
        # 8. Adapter blocked: BLE disabled with a reason; LAN/local state stay.
        # ------------------------------------------------------------------
        state = read_json(ble_state_path)
        state["adapter"]["blocked"] = True
        atomic_write_json(ble_state_path, state)
        blocked_body = wait_until(
            lambda: (lambda body: body if (
                body["ble"]["enabled"] is False
                and body["ble"]["reason"] == "adapter_blocked"
                and body["ble"]["adapters"]
                and body["ble"]["adapters"][0]["state"] == "blocked"
            ) else None)(rpc.discovery_candidates("req-candidates-blocked")),
            5.0,
            "blocked adapter reports BLE disabled",
        )
        check(blocked_body["ble"]["reason"] == "adapter_blocked", "BLE disabled reason is adapter_blocked", str(blocked_body["ble"]))
        check(len(hue_candidates_from(blocked_body)) == 1, "LAN discovery is unaffected by blocked BLE adapter", str(blocked_body["candidates"]))
        snap_blocked = rpc.snapshot("req-snap-blocked")
        check(len(snap_blocked["devices"]) == 1 and snap_blocked["devices"][0]["id"] == device_id, "local BLE device state is retained while blocked", str(snap_blocked["devices"]))
        check(len(snap_blocked["descriptors"]) == 1 and snap_blocked["descriptors"][0]["target"] == target_id, "local battery capability is retained while blocked")

        # Recovery: unblock adapter and deliver fresh 91.
        state = read_json(ble_state_path)
        state["adapter"]["blocked"] = False
        target = target_device(state)
        target["battery_level"] = 91
        state["notify_seq"] = 6
        atomic_write_json(ble_state_path, state)
        recovered_body = wait_until(
            lambda: (lambda body: body if (
                body["ble"]["enabled"] is True
                and body["ble"]["scanning"] is True
            ) else None)(rpc.discovery_candidates("req-candidates-unblocked")),
            5.0,
            "unblocked adapter recovers BLE scanning",
        )
        check(recovered_body["ble"]["scanning"] is True, "BLE scanning resumes after adapter unblock", str(recovered_body["ble"]))
        snap_unblock = wait_until(
            lambda: (lambda snap: snap if only_observation(snap)["value"] == 91 else None)(
                rpc.snapshot("req-snap-unblocked")
            ),
            5.0,
            "fresh battery notification after adapter recovery",
        )
        check(only_observation(snap_unblock)["quality"] == "confirmed", "adapter recovery observation is confirmed", str(only_observation(snap_unblock)))
        check(len(snap_unblock["devices"]) == 1 and snap_unblock["devices"][0]["id"] == device_id, "adapter recovery keeps one device")

        # ------------------------------------------------------------------
        # 9. Adapter absent: BLE disabled with adapter_absent, then recovery.
        # ------------------------------------------------------------------
        state = read_json(ble_state_path)
        state["adapter"]["present"] = False
        atomic_write_json(ble_state_path, state)
        absent_body = wait_until(
            lambda: (lambda body: body if (
                body["ble"]["enabled"] is False
                and body["ble"]["reason"] == "adapter_absent"
            ) else None)(rpc.discovery_candidates("req-candidates-absent")),
            5.0,
            "absent adapter reports BLE disabled",
        )
        check(absent_body["ble"]["adapters"] and absent_body["ble"]["adapters"][0]["state"] == "absent", "adapter status reports absent", str(absent_body["ble"]))
        check(len(hue_candidates_from(absent_body)) == 1, "LAN discovery is unaffected by absent BLE adapter")
        snap_absent = rpc.snapshot("req-snap-absent")
        check(len(snap_absent["devices"]) == 1 and snap_absent["devices"][0]["id"] == device_id, "local device state survives absent adapter", str(snap_absent["devices"]))

        state = read_json(ble_state_path)
        state["adapter"]["present"] = True
        target = target_device(state)
        target["battery_level"] = 92
        atomic_write_json(ble_state_path, state)
        snap_adapter_back = wait_until(
            lambda: (lambda snap: snap if(
                only_observation(snap)["value"] == 92
                and only_observation(snap)["quality"] == "confirmed"
            ) else None)(rpc.snapshot("req-snap-adapter-back")),
            8.0,
            "fresh battery reading after adapter returns",
        )
        check(len(snap_adapter_back["devices"]) == 1 and snap_adapter_back["devices"][0]["id"] == device_id, "adapter return keeps one device")
        adapter_back_body = wait_until(
            lambda: (lambda body: body if (
                body["ble"]["enabled"] is True
                and body["ble"]["enrollments"]
                and body["ble"]["enrollments"][0]["state"] == "connected"
                and body["ble"]["stats"]["gatt_subscribes"] >= 3
            ) else None)(rpc.discovery_candidates("req-candidates-adapter-back")),
            5.0,
            "adapter return reconnects and resubscribes",
        )
        check(adapter_back_body["ble"]["stats"]["gatt_writes"] == 0, "adapter recovery performs zero GATT writes", str(adapter_back_body["ble"]["stats"]))

        # ------------------------------------------------------------------
        # 10. Restart homed: persisted BLE instance, identity and secret are
        #     restored and re-enrolled with the simulated peripheral.
        # ------------------------------------------------------------------
        connections.remove(conn)
        conn.close()
        code = stop_homed(process, log_handle)
        process = None
        log_handle = None
        check(code == 0, "homed exits cleanly before BLE restore restart", f"exit code {code}")

        process, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, config_path, announcements_path, secrets_path, ble_state_path
        )
        conn = connect_ipc(process, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)
        snap_boot = wait_until(
            lambda: (lambda snap: snap if (
                only_observation(snap)["value"] == 92
                and only_observation(snap)["quality"] == "confirmed"
            ) else None)(rpc.snapshot("req-snap-boot-restore")),
            8.0,
            "persisted BLE instance refreshes after homed restart",
        )
        check(len(snap_boot["devices"]) == 1 and snap_boot["devices"][0]["id"] == device_id, "homed restart preserves one BLE device ID", str(snap_boot["devices"]))
        check(len(snap_boot["descriptors"]) == 1 and snap_boot["descriptors"][0]["target"] == target_id, "homed restart preserves battery capability ID")
        boot_body = wait_until(
            lambda: (lambda body: body if (
                body["ble"]["enabled"] is True
                and body["ble"]["enrollments"]
                and body["ble"]["enrollments"][0]["state"] == "connected"
                and body["ble"]["enrollments"][0]["external_device"] == external_id
                and body["ble"]["stats"]["gatt_subscribes"] >= 1
            ) else None)(rpc.discovery_candidates("req-candidates-boot-restore")),
            5.0,
            "homed restart reconnects persisted BLE enrollment",
        )
        boot_stats = boot_body["ble"]["stats"]
        check(boot_stats["pair_attempts"] == 0, "homed restart re-enrolls without implicit pairing", str(boot_stats))
        check(boot_stats["gatt_writes"] == 0, "homed restart performs zero GATT writes", str(boot_stats))
        rows_boot = db_instance_rows(db_path)
        check(len(rows_boot) == 1 and rows_boot[0][0] == instance_id and rows_boot[0][2] == external_id, "homed restart keeps one persisted BLE instance", str(rows_boot))
        rpc.scan("req-scan-after-homed-restart")
        wait_until(
            lambda: (lambda body: body if len(hue_candidates_from(body)) == 1 else None)(
                rpc.discovery_candidates("req-candidates-lan-restart")
            ),
            5.0,
            "LAN discovery works after homed restart",
        )

        # ------------------------------------------------------------------
        # 11. Revoked permissions fail closed without crash or writes.
        # ------------------------------------------------------------------
        stale_before_revoke = boot_body["ble"]["stats"].get("stale_events", 0)
        state = read_json(ble_state_path)
        state["revoke_permissions"] = True
        state["restart_seq"] = 2
        atomic_write_json(ble_state_path, state)
        revoked_body = wait_until(
            lambda: (lambda body: body if (
                body["ble"]["enrollments"]
                and body["ble"]["enrollments"][0]["state"] == "failed"
                and body["ble"]["enrollments"][0]["reason"] == "security_rejected"
                and body["ble"]["stats"]["security_rejections"] >= 1
            ) else None)(rpc.discovery_candidates("req-candidates-revoked")),
            8.0,
            "revoked permissions fail closed",
        )
        revoked_stats = revoked_body["ble"]["stats"]
        check(revoked_body["ble"]["enrollments"][0]["state"] == "failed", "revoked enrollment is failed", str(revoked_body["ble"]["enrollments"]))
        check(revoked_stats["security_rejections"] >= 1, "revoked permission rejection is counted", str(revoked_stats))
        check(revoked_stats.get("stale_events", 0) > stale_before_revoke, "revoked subscription is marked stale", str(revoked_stats))
        check(revoked_stats["gatt_writes"] == 0, "revocation performs zero GATT writes", str(revoked_stats))
        check(revoked_stats["gatt_unauthorized_writes"] == 0, "revocation performs zero unauthorized writes", str(revoked_stats))
        check(revoked_stats["pair_attempts"] == 0, "revocation performs zero implicit pairing attempts", str(revoked_stats))
        check(process.poll() is None, "homed stays alive after revoked permissions")
        snap_revoked = rpc.snapshot("req-snap-revoked")
        check(len(snap_revoked["devices"]) == 1 and snap_revoked["devices"][0]["id"] == device_id, "revocation does not duplicate or delete the device")
        revoked_obs = only_observation(snap_revoked)
        check(revoked_obs["value"] == 92, "revoked permissions preserve last known value", str(revoked_obs))
        check(revoked_obs["quality"] == "stale", "revoked permissions mark battery observation stale", str(revoked_obs))
        check(snap_revoked["devices"][0]["available"] is False, "revoked device is unavailable", str(snap_revoked["devices"]))
        check(len(hue_candidates_from(rpc.discovery_candidates("req-candidates-revoked-lan"))) == 1, "LAN discovery remains functional after BLE revocation")
        check(stat.S_IMODE(secrets_path.stat().st_mode) == 0o600, "scoped credential file remains mode 0600")
        check(secret_value.encode() not in log_path.read_bytes(), "credential value never appears in homed log")

        connections.remove(conn)
        conn.close()
        code = stop_homed(process, log_handle)
        process = None
        log_handle = None
        check(code == 0, "homed exits cleanly on SIGTERM", f"exit code {code}")

        print("[PASS] Stage 2b exit test completed", flush=True)
        return 0
    except Exception as exc:
        print(f"[FAIL] Stage 2b exit test failed: {exc}", flush=True)
        return 1
    finally:
        for conn in connections:
            try:
                conn.close()
            except OSError:
                pass
        if process is not None:
            try:
                stop_homed(process, log_handle)
            except Exception:
                pass
        elif log_handle is not None:
            try:
                log_handle.close()
            except OSError:
                pass
        if tmpdir is not None:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

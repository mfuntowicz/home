#!/usr/bin/env python3
"""Stage 2 exit test for homed.

Proves the section 12 Stage 2 exit criteria against the real built binary with
the deterministic Hue simulator and simulated mDNS announcements:

- Discover one bridge through duplicate/multiple announcements and scan cooldown.
- Pair once through the setup flow (physical button), exercising stale tokens,
  failed-submission cap, duplicate attempt rejection and scoped secret storage.
- Observe Hue devices, capabilities and confirmed observations in the snapshot.
- Control a light through the IPC command pipeline with readback and dedup.
- Add a second bulb at runtime without restarting homed.
- Reject spoofable endpoint changes, then apply an owner-approved IP change
  while preserving device and capability identities and control.
- Restart homed and retain the paired instance, credentials, state and IDs.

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
UI_INDEX = REPO / "ui" / "build" / "index.html"

BRIDGE_ID = "001788fffe123456"
OTHER_BRIDGE_ID = "001788fffe654321"
INITIAL_ADDRESS = "192.0.2.10"
NEW_ADDRESS = "192.0.2.11"
SPOOF_ADDRESS = "192.0.2.12"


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
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, separators=(",", ":"), ensure_ascii=True), encoding="utf-8")
    os.replace(tmp, path)


def initial_sim_state():
    return {
        "version": 1,
        "power": False,
        "brightness": 50,
        "temperature": 215,
        "battery": 88,
        "writes": 0,
        "hue": {
            "bridge_name": "Test Hue Bridge",
            "lights": [
                {
                    "id": "light-1",
                    "device_id": "dev-hue-color-1",
                    "name": "Living room lamp",
                    "on": True,
                    "brightness": 72,
                    "mirek": 350,
                    "xy": [0.4573, 0.41],
                }
            ],
            "sensors": [
                {
                    "kind": "motion",
                    "id": "motion-1",
                    "device_id": "dev-hue-motion-1",
                    "name": "Hall sensor",
                    "motion": True,
                },
                {
                    "kind": "light_level",
                    "id": "light-level-1",
                    "device_id": "dev-hue-motion-1",
                    "name": "Hall sensor",
                    "light_level": 420,
                },
                {
                    "kind": "temperature",
                    "id": "temperature-1",
                    "device_id": "dev-hue-motion-1",
                    "name": "Hall sensor",
                    "temperature": 2150,
                },
                {
                    "kind": "device_power",
                    "id": "power-1",
                    "device_id": "dev-hue-motion-1",
                    "name": "Hall sensor",
                    "battery": 87.0,
                },
                {
                    "kind": "button",
                    "id": "button-1",
                    "device_id": "dev-hue-button-1",
                    "name": "Hall button",
                    "button_event": "initial_press",
                },
            ],
        },
    }


def announcement(instance_name, address, port, bridge_id, ttl_ms=120000):
    return {
        "transport": "mdns",
        "service_type": "_hue._tcp.local.",
        "instance_name": instance_name,
        "addresses": [address],
        "port": port,
        "attributes": f"bridgeid={bridge_id};modelid=BSB002;swversion=1950000000",
        "ttl_ms": ttl_ms,
    }


def announcements_doc(address, port=443, bridge_id=BRIDGE_ID, triple=True):
    entries = [
        announcement("Philips Hue bridge", address, port, bridge_id),
        announcement("Philips Hue bridge", address, port, bridge_id),
        announcement("Philips Hue bridge duplicate", address, port, bridge_id),
    ] if triple else [announcement("Philips Hue bridge", address, port, bridge_id)]
    return {"interface": "eth0", "announcements": entries}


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
    body = recv_exact(conn, length)
    return json.loads(body.decode("utf-8"))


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
        return body["candidates"]

    def scan(self, request_id):
        frame = self.request(request_id, "discovery", {"action": "scan"})
        if frame.get("kind") != "discovery" or frame["body"].get("action") != "scan_started":
            raise ExitTestFailure(f"scan request failed: {frame}")
        return frame["body"]["scan_id"]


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


def start_homed(tmpdir, config_path, state_path, announcements_path, secrets_path):
    sock_dir = tmpdir / "run"
    db_path = tmpdir / "home.db"
    log_path = tmpdir / "homed.log"
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("HOME_SECRET") or key.startswith("HOME_SIMULATOR") or key.startswith("HOME_DISCOVERY") or key in (
            "HOME_SOCKET_DIR",
            "HOME_DB",
            "HOME_CONFIG",
            "HOME_SECRETS",
            "HOME_REFRESH_MS",
            "HOME_RECONCILE_MS",
            "HOME_INTERFACES",
        ):
            env.pop(key, None)
    log_handle = open(log_path, "ab")
    command = [
        str(HOMED),
        "--socket-dir", str(sock_dir),
        "--db", str(db_path),
        "--config", str(config_path),
        "--secrets", str(secrets_path),
        "--simulator-state", str(state_path),
        "--discovery-announcements", str(announcements_path),
        "--interface", "eth0",
        "--refresh-ms", "60000",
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


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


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


def setup_start(rpc, candidate_id, request_id):
    frame = rpc.request(request_id, "setup", {
        "action": "start",
        "integration": "hue",
        "candidate_id": candidate_id,
    })
    if frame.get("kind") != "setup" or frame["body"].get("action") != "step":
        raise ExitTestFailure(f"setup start failed: {frame}")
    return frame["body"]["setup_id"], frame["body"]["step"]


def setup_advance(rpc, setup_id, step_token, input_value, request_id):
    frame = rpc.request(request_id, "setup", {
        "action": "advance",
        "setup_id": setup_id,
        "step_token": step_token,
        "input": input_value,
    })
    return frame


def expect_error_frame(frame, code, label):
    check(
        frame.get("kind") == "error" and frame.get("body", {}).get("code") == code,
        label,
        str(frame),
    )


def db_instance_row(db_path, external_id=BRIDGE_ID):
    conn = open_readonly(db_path, timeout=5.0)
    try:
        row = conn.execute(
            "SELECT lower(hex(id)), integration, external_id, config_json, secret_ref FROM instances WHERE external_id = ?;",
            (external_id,),
        ).fetchone()
        return row
    finally:
        conn.close()


def db_instance_count(db_path):
    conn = open_readonly(db_path, timeout=5.0)
    try:
        return conn.execute("SELECT count(*) FROM instances WHERE tombstoned = 0;").fetchone()[0]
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


def snapshot_device_map(snapshot):
    return {device["name"]: device["id"] for device in snapshot["devices"]}


def observations_by_target(snapshot):
    return {item["target"]: item for item in snapshot["observations"]}


def descriptors_by_target(snapshot):
    return {item["target"]: item for item in snapshot["descriptors"]}


def config_endpoint(db_path):
    row = db_instance_row(db_path)
    if row is None:
        return None
    config = json.loads(row[3])
    return config.get("endpoint")


def check_secret_and_logs(secret_value, tmpdir, db_path, log_path):
    mode = stat.S_IMODE(db_path.parent.joinpath("homed.secrets").stat().st_mode)
    check(mode == 0o600, "scoped secret file is mode 0600", oct(mode))
    secret_bytes = secret_value.encode("utf-8")
    check(
        secret_bytes not in db_path.read_bytes(),
        "SQLite database stores only the credential reference, never the secret value",
    )
    wal_path = Path(str(db_path) + "-wal")
    if wal_path.exists():
        check(
            secret_bytes not in wal_path.read_bytes(),
            "SQLite WAL contains no credential value",
        )
    if log_path.exists():
        check(
            secret_bytes not in log_path.read_bytes(),
            "homed log never contains the credential value",
        )


def command_body(command_id, target, value, epoch, revision):
    return {
        "command_id": command_id,
        "target": target,
        "value": value,
        "expected_epoch": epoch,
        "expected_revision": revision,
    }


def send_command(rpc, request_id, body):
    frame = rpc.request(request_id, "command", body)
    if frame.get("kind") == "error":
        raise ExitTestFailure(f"command error: {frame.get('body')}")
    if frame.get("kind") != "result":
        raise ExitTestFailure(f"unexpected command response: {frame}")
    return frame["body"]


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
        for flag in ("--discovery-announcements", "--secrets", "--reconcile-ms", "--interface", "/clip/v2/resource", "/eventstream/clip/v2"):
            check(flag in help_text, f"homed --help documents {flag}", help_text[-2000:])

        check(UI_INDEX.exists(), "Rust static Svelte UI build exists at ui/build/index.html")
        check(
            "script" in UI_INDEX.read_text(encoding="utf-8", errors="replace").lower(),
            "static UI index references compiled scripts",
        )

        tmpdir = Path(tempfile.mkdtemp(prefix="stage2-exit-"))
        config_path = tmpdir / "config.json"
        config_path.write_text("[]", encoding="utf-8")
        state_path = tmpdir / "sim-state.json"
        announcements_path = tmpdir / "announcements.json"
        secrets_path = tmpdir / "homed.secrets"
        atomic_write_json(state_path, initial_sim_state())
        atomic_write_json(announcements_path, announcements_doc(INITIAL_ADDRESS, triple=True))

        # ------------------------------------------------------------------
        # 1. First boot: discover bridge through duplicate announcements.
        # ------------------------------------------------------------------
        process, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, config_path, state_path, announcements_path, secrets_path
        )
        conn = connect_ipc(process, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)

        scan_id = rpc.scan("req-scan-1")
        check(bool(scan_id), "scan start returns a scan ID", scan_id)
        reused_scan = rpc.scan("req-scan-2")
        check(
            reused_scan == scan_id,
            "scan start during the 30 s cooldown reuses the existing scan ID",
            f"{reused_scan} != {scan_id}",
        )

        candidates = wait_until(
            lambda: (lambda items: items if len(items) >= 1 else None)(rpc.discovery_candidates("req-candidates-0")),
            5.0,
            "bridge candidate",
        )
        check(
            len(candidates) == 1,
            "duplicate announcements produce exactly one bridge candidate",
            str(candidates),
        )
        candidate = candidates[0]
        check(candidate["integration"] == "hue", "candidate belongs to hue", str(candidate))
        check(candidate["transport"] == "mdns", "candidate transport is mdns", str(candidate))
        check(candidate["service_type"] == "_hue._tcp.local.", "candidate service type is Hue", str(candidate))
        check(candidate["addresses"] == [INITIAL_ADDRESS], "candidate advertises the initial address", str(candidate))
        check(candidate.get("port") == 443, "candidate advertises port 443", str(candidate))
        check(
            candidate.get("attributes", {}).get("bridgeid") == BRIDGE_ID,
            "candidate exposes bridgeid TXT attribute",
            str(candidate),
        )
        candidate_id = candidate["id"]

        # ------------------------------------------------------------------
        # 2. Setup flow: stale tokens, duplicate serialization, failure cap,
        #    then one successful physical-button pairing.
        # ------------------------------------------------------------------
        setup_a, step_a = setup_start(rpc, candidate_id, "req-setup-a1")
        check(step_a["type"] == "physical_button", "setup starts with a physical button step", str(step_a))
        expect_error_frame(
            setup_advance(rpc, setup_a, "0" * 32, {"type": "confirmation", "confirmed": True}, "req-setup-stale"),
            "conflict",
            "stale setup step token is rejected",
        )
        expect_error_frame(
            rpc.request("req-setup-dup-active", "setup", {
                "action": "start",
                "integration": "hue",
                "candidate_id": candidate_id,
            }),
            "invalid_request",
            "duplicate setup start while a flow is active is rejected",
        )

        token = step_a["step_token"]
        for attempt in range(4):
            frame = setup_advance(
                rpc, setup_a, token, {"type": "fields", "values": {}}, f"req-setup-fail-{attempt}"
            )
            check(
                frame.get("kind") == "setup"
                and frame["body"]["step"]["type"] == "recoverable_failure",
                f"failed setup submission {attempt + 1} returns a recoverable failure",
                str(frame),
            )
            token = frame["body"]["step"]["step_token"]
        check(not frame["body"]["step"]["retryable"], "closed setup does not offer a dead retry")
        expect_error_frame(
            setup_advance(rpc, setup_a, token, {"type": "fields", "values": {}}, "req-setup-cap"),
            "conflict",
            "setup flow is closed after five failed submissions",
        )

        setup_b, step_b = setup_start(rpc, candidate_id, "req-setup-b1")
        check(step_b["type"] == "physical_button", "fresh setup flow starts with physical button", str(step_b))
        completion = setup_advance(
            rpc, setup_b, step_b["step_token"], {"type": "confirmation", "confirmed": True}, "req-setup-b2"
        )
        check(
            completion.get("kind") == "setup"
            and completion["body"]["step"]["type"] == "completion",
            "physical button confirmation completes pairing",
            str(completion),
        )
        instance_id = completion["body"]["step"]["instance_id"]
        check(bool(instance_id), "setup completion returns the paired instance ID", str(completion))

        expect_error_frame(
            rpc.request("req-setup-dup-paired", "setup", {
                "action": "start",
                "integration": "hue",
                "candidate_id": candidate_id,
            }),
            "invalid_request",
            "second setup attempt for the paired bridge is rejected",
        )
        check(db_instance_count(db_path) == 1, "pairing creates exactly one persisted Hue instance")

        row = db_instance_row(db_path)
        check(row is not None, "paired Hue instance is persisted in SQLite")
        db_instance_id, db_integration, db_external_id, config_json, secret_ref = row
        check(db_instance_id == instance_id, "snapshot/database instance ID matches setup completion", str(row))
        check(db_integration == "hue" and db_external_id == BRIDGE_ID, "instance keeps verified bridge identity", str(row))
        config = json.loads(config_json)
        check(config.get("endpoint") == INITIAL_ADDRESS, "instance persists initial verified endpoint", config_json)
        check(config.get("port") == 443, "instance persists Hue port 443", config_json)
        check(
            isinstance(config.get("settings"), dict) and config["settings"].get("bridgeid") == BRIDGE_ID,
            "versioned config settings include Hue bridgeid/attributes",
            config_json,
        )
        check(bool(secret_ref) and ":" in secret_ref, "database stores a scoped secret reference only", str(secret_ref))
        check(secrets_path.exists(), "paired credential is stored in the scoped secret file")
        stored_secrets = read_json(secrets_path)
        check(len(stored_secrets) == 1, "scoped secret file stores one paired credential", str(stored_secrets))
        secret_key, secret_value = next(iter(stored_secrets.items()))
        check(secret_ref == secret_key, "database secret_ref matches the secret file key", f"{secret_ref} vs {secret_key}")
        check(len(secret_value) >= 32, "generated Hue credential is non-trivial")
        check_secret_and_logs(secret_value, tmpdir, db_path, log_path)

        # ------------------------------------------------------------------
        # 3. Snapshot reflects bridge devices and Hue capabilities.
        # ------------------------------------------------------------------
        snapshot = rpc.snapshot("req-snap-1")
        check(snapshot["epoch"].startswith("boot-"), "snapshot carries a boot epoch", snapshot["epoch"])
        check(
            isinstance(snapshot["revision"], str) and snapshot["revision"].isdigit(),
            "snapshot revision is a decimal string",
            snapshot["revision"],
        )
        device_names = {device["name"] for device in snapshot["devices"]}
        check(
            device_names == {"Living room lamp", "Hall sensor", "Hall button"},
            "snapshot exposes paired Hue bridge devices",
            str(device_names),
        )
        check(
            all(device["instance_id"] == instance_id for device in snapshot["devices"]),
            "all Hue devices belong to the paired bridge instance",
            str(snapshot["devices"]),
        )
        check(
            all(device["available"] for device in snapshot["devices"]),
            "paired Hue devices are available",
            str(snapshot["devices"]),
        )
        db_devices, db_caps = db_device_capability_map(db_path)
        check(len(db_caps) == 9, "Hue inventory persists nine capabilities", str(len(db_caps)))
        snapshot_device_ids = snapshot_device_map(snapshot)
        check(snapshot_device_ids.get("Living room lamp") == db_devices["dev-hue-color-1"], "lamp device ID matches database")
        check(snapshot_device_ids.get("Hall sensor") == db_devices["dev-hue-motion-1"], "sensor device ID matches database")
        check(snapshot_device_ids.get("Hall button") == db_devices["dev-hue-button-1"], "button device ID matches database")

        descriptors = descriptors_by_target(snapshot)
        for expected_kind in ("power", "brightness", "color_temperature", "rgb", "motion", "illuminance", "temperature", "battery", "button"):
            check(
                any(item["kind"] == expected_kind for item in snapshot["descriptors"]),
                f"snapshot includes {expected_kind} descriptor",
                str([item["kind"] for item in snapshot["descriptors"]]),
            )
        observations = observations_by_target(snapshot)
        lamp_power_target = db_caps[("dev-hue-color-1", "light-1", "power")]
        lamp_brightness_target = db_caps[("dev-hue-color-1", "light-1", "brightness")]
        lamp_power_obs = observations[lamp_power_target]
        check(lamp_power_obs["value"] is True, "snapshot lamp power observation is true", str(lamp_power_obs))
        check(lamp_power_obs["quality"] == "confirmed", "initial Hue observation quality is confirmed", str(lamp_power_obs))
        brightness_obs = observations[lamp_brightness_target]
        check(brightness_obs["value"] == 72, "snapshot lamp brightness is 72", str(brightness_obs))
        sensor_motion_target = db_caps[("dev-hue-motion-1", "motion-1", "motion")]
        check(observations[sensor_motion_target]["value"] is True, "snapshot motion observation is true")
        check(
            len(snapshot["observations"]) == 8,
            "snapshot includes all eight initial Hue observations",
            str(len(snapshot["observations"])),
        )

        # ------------------------------------------------------------------
        # 4. Command pipeline: control light with readback confirmation, dedup.
        # ------------------------------------------------------------------
        power_command_id = "018fd7e6-40b5-75a0-972d-44c2f78ccd78"
        power_body = command_body(
            power_command_id,
            lamp_power_target,
            False,
            snapshot["epoch"],
            observations[lamp_power_target]["revision"],
        )
        result = send_command(rpc, "req-cmd-power", power_body)
        check(result["status"] == "confirmed", "power command is confirmed by readback", str(result))
        check(result["command_id"] == power_command_id, "command result echoes command_id", str(result))
        state = read_json(state_path)
        check(state["writes"] == 1, "power command increments simulator write count", str(state["writes"]))
        check(state["hue"]["lights"][0]["on"] is False, "simulator persisted light power off", str(state["hue"]["lights"][0]))

        snapshot = rpc.snapshot("req-snap-2")
        observations = observations_by_target(snapshot)
        lamp_power_obs = observations[lamp_power_target]
        check(lamp_power_obs["value"] is False, "snapshot reflects controlled power value", str(lamp_power_obs))
        check(lamp_power_obs["quality"] == "confirmed", "controlled power remains confirmed", str(lamp_power_obs))

        brightness_body = command_body(
            "cmd-brightness-1",
            lamp_brightness_target,
            40,
            snapshot["epoch"],
            observations[lamp_brightness_target]["revision"],
        )
        result = send_command(rpc, "req-cmd-brightness", brightness_body)
        check(result["status"] == "confirmed", "brightness command is confirmed by readback", str(result))
        state = read_json(state_path)
        check(state["writes"] == 2, "brightness command increments simulator write count", str(state["writes"]))
        snapshot = rpc.snapshot("req-snap-3")
        observations = observations_by_target(snapshot)
        check(
            observations[lamp_brightness_target]["value"] == 40,
            "snapshot reflects brightness 40 after command",
            str(observations[lamp_brightness_target]),
        )

        retry_result = send_command(rpc, "req-cmd-retry", power_body)
        check(retry_result["status"] == "confirmed", "identical command retry returns stored confirmation", str(retry_result))
        state = read_json(state_path)
        check(state["writes"] == 2, "deduplicated command retry performs no additional write", str(state["writes"]))

        devices_after_pair, caps_after_pair = db_device_capability_map(db_path)
        ids_before_runtime_change = dict(snapshot_device_map(rpc.snapshot("req-snap-before-runtime")))
        caps_before_runtime_change = dict(caps_after_pair)

        # ------------------------------------------------------------------
        # 5. Add a second bulb at runtime (state file mutation + event stream).
        # ------------------------------------------------------------------
        state = read_json(state_path)
        state["hue"]["lights"].append({
            "id": "light-2",
            "device_id": "dev-hue-color-2",
            "name": "Desk lamp",
            "on": False,
            "brightness": 10,
            "mirek": 200,
            "xy": [0.3127, 0.329],
        })
        atomic_write_json(state_path, state)
        snapshot = wait_until(
            lambda: (lambda snap: snap if "Desk lamp" in snapshot_device_map(snap) else None)(rpc.snapshot("req-snap-poll")),
            5.0,
            "second bulb enumerated at runtime",
        )
        device_names = snapshot_device_map(snapshot)
        check(
            set(device_names) == {"Living room lamp", "Desk lamp", "Hall sensor", "Hall button"},
            "second bulb appears at runtime without restart",
            str(device_names),
        )
        check(len(snapshot["devices"]) == 4, "runtime inventory adds exactly one new device", str(snapshot["devices"]))
        check(
            len(snapshot["descriptors"]) == 13,
            "runtime inventory includes four capabilities for the second bulb",
            str(len(snapshot["descriptors"])),
        )
        devices_after_bulb, caps_after_bulb = db_device_capability_map(db_path)
        desk_target = caps_after_bulb[("dev-hue-color-2", "light-2", "brightness")]
        observations = observations_by_target(snapshot)
        check(desk_target in observations, "second bulb has an initial confirmed observation", str(observations.keys()))
        check(observations[desk_target]["value"] == 10, "second bulb initial brightness is 10", str(observations[desk_target]))
        check(
            all(
                devices_after_bulb[name] == devices_after_pair[name]
                for name in ("dev-hue-color-1", "dev-hue-motion-1", "dev-hue-button-1")
            ),
            "adding a bulb preserves existing device IDs",
        )
        ids_after_bulb = snapshot_device_map(rpc.snapshot("req-snap-after-bulb"))
        caps_after_bulb_snapshot = dict(caps_after_bulb)

        desk_body = command_body(
            "cmd-desk-brightness-1",
            desk_target,
            45,
            snapshot["epoch"],
            observations[desk_target]["revision"],
        )
        result = send_command(rpc, "req-cmd-desk", desk_body)
        check(result["status"] == "confirmed", "second bulb command is confirmed", str(result))
        state = read_json(state_path)
        check(state["writes"] == 3, "second bulb command increments simulator writes", str(state["writes"]))
        snapshot = rpc.snapshot("req-snap-desk")
        observations = observations_by_target(snapshot)
        check(observations[desk_target]["value"] == 45, "second bulb brightness readback is 45", str(observations[desk_target]))

        # ------------------------------------------------------------------
        # 6. Only a trusted local configuration change may move this bridge.
        # ------------------------------------------------------------------
        # A different bridge identity claiming the new address must not update
        # the configured instance or reuse its credential.
        atomic_write_json(
            announcements_path,
            announcements_doc(SPOOF_ADDRESS, port=443, bridge_id=OTHER_BRIDGE_ID, triple=False),
        )
        rpc.scan("req-scan-other-bridge")
        row = db_instance_row(db_path)
        check(
            json.loads(row[3])["endpoint"] == INITIAL_ADDRESS,
            "unverified bridge identity claim cannot change the configured endpoint",
            row[3],
        )

        # Same identity at a disallowed port is still unverified by endpoint policy.
        atomic_write_json(
            announcements_path,
            announcements_doc(NEW_ADDRESS, port=8443, bridge_id=BRIDGE_ID, triple=False),
        )
        rpc.scan("req-scan-disallowed-port")
        row = db_instance_row(db_path)
        check(
            json.loads(row[3])["endpoint"] == INITIAL_ADDRESS,
            "disallowed replacement endpoint keeps the previous verified endpoint",
            row[3],
        )
        snapshot = rpc.snapshot("req-snap-rejected-endpoint")
        check(
            snapshot_device_map(snapshot) == ids_after_bulb,
            "rejected endpoint change keeps device IDs",
            f"{snapshot_device_map(snapshot)} vs {ids_after_bulb}",
        )
        lamp_power_obs = observations_by_target(snapshot)[lamp_power_target]
        result = send_command(
            rpc,
            "req-cmd-while-unverified",
            command_body(
                "cmd-while-unverified",
                lamp_power_target,
                True,
                snapshot["epoch"],
                lamp_power_obs["revision"],
            ),
        )
        check(result["status"] == "confirmed", "light remains controllable at the previous endpoint", str(result))
        state = read_json(state_path)
        check(state["writes"] == 4, "control at previous endpoint increments simulator writes", str(state["writes"]))

        # A matching bridgeid TXT record on the right port is still just a hint.
        atomic_write_json(
            announcements_path,
            announcements_doc(NEW_ADDRESS, port=443, bridge_id=BRIDGE_ID, triple=True),
        )
        rpc.scan("req-scan-rediscover")
        check(config_endpoint(db_path) == INITIAL_ADDRESS,
              "same-ID advertisements cannot redirect the paired bridge")
        check(read_json(secrets_path) == stored_secrets, "unverified claims leave paired credentials alone")
        check(read_json(state_path)["writes"] == 4, "rediscovery performs no device writes")

        # Model the local owner independently verifying the new locator. Change
        # only the endpoint in the paired configuration, not the credential.
        connections.remove(conn)
        conn.close()
        code = stop_homed(process, log_handle)
        process = None
        log_handle = None
        check(code == 0, "homed stops cleanly before owner reconfiguration", f"exit code {code}")
        owner_config = json.loads(config_json)
        owner_config["endpoint"] = NEW_ADDRESS
        atomic_write_json(config_path, [owner_config])
        process, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, config_path, state_path, announcements_path, secrets_path
        )
        conn = connect_ipc(process, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)
        rpc.scan("req-scan-owner-approved")
        row = db_instance_row(db_path)
        config = json.loads(row[3])
        check(config["endpoint"] == NEW_ADDRESS, "owner-approved IP change updates persisted locator", row[3])
        check(config["port"] == 443, "verified locator update keeps port 443", row[3])
        check(
            isinstance(config["settings"], dict) and config["settings"].get("bridgeid") == BRIDGE_ID,
            "verified locator update preserves bridgeid settings",
            row[3],
        )
        check(
            row[0] == db_instance_id and row[2] == BRIDGE_ID and row[4] == secret_ref,
            "owner-approved locator update preserves instance identity and credential reference",
            str(row),
        )

        snapshot = rpc.snapshot("req-snap-after-ip")
        check(
            snapshot_device_map(snapshot) == ids_after_bulb,
            "device IDs are retained across the verified IP change",
            f"{snapshot_device_map(snapshot)} vs {ids_after_bulb}",
        )
        check(
            dict(db_device_capability_map(db_path)[1]) == caps_after_bulb_snapshot,
            "capability IDs are retained across the verified IP change",
        )
        check(len(snapshot["devices"]) == 4, "IP change does not duplicate devices", str(snapshot["devices"]))
        # Duplicate announcements for the configured bridge must not create a
        # second discovery candidate or duplicate device.
        candidates_after = rpc.discovery_candidates("req-candidates-after")
        check(
            not any(item.get("attributes", {}).get("bridgeid") == BRIDGE_ID for item in candidates_after),
            "configured bridge is not offered as a duplicate candidate after pairing",
            str(candidates_after),
        )
        observations = observations_by_target(snapshot)
        check(lamp_power_target in observations, "light observation survives IP change", str(observations.keys()))
        result = send_command(
            rpc,
            "req-cmd-after-ip",
            command_body(
                "cmd-after-ip",
                lamp_power_target,
                False,
                snapshot["epoch"],
                observations[lamp_power_target]["revision"],
            ),
        )
        check(result["status"] == "confirmed", "light remains controllable after verified IP change", str(result))
        state = read_json(state_path)
        check(state["writes"] == 5, "control after IP change increments simulator writes", str(state["writes"]))

        # Stop cleanly before restart.
        connections.remove(conn)
        conn.close()
        code = stop_homed(process, log_handle)
        process = None
        log_handle = None
        check(code == 0, "homed exits cleanly on SIGTERM", f"exit code {code}")

        # ------------------------------------------------------------------
        # 7. Restart homed: paired instance, credentials, state and IDs stay.
        # ------------------------------------------------------------------
        # No seed on this boot: the new locator must come from SQLite.
        atomic_write_json(config_path, [])
        process, sock_path, log_path, log_handle, db_path = start_homed(
            tmpdir, config_path, state_path, announcements_path, secrets_path
        )
        conn = connect_ipc(process, sock_path, log_path)
        connections.append(conn)
        rpc = Rpc(conn)
        snapshot_restart = rpc.snapshot("req-snap-restart")
        check(snapshot_restart["epoch"] != snapshot["epoch"], "restart uses a new boot epoch")
        check(
            snapshot_device_map(snapshot_restart) == ids_after_bulb,
            "device IDs survive restart",
            f"{snapshot_device_map(snapshot_restart)} vs {ids_after_bulb}",
        )
        check(
            dict(db_device_capability_map(db_path)[1]) == caps_after_bulb_snapshot,
            "capability IDs survive restart",
        )
        check(db_instance_count(db_path) == 1, "paired instance survives restart without duplication")
        check(db_instance_row(db_path)[0] == db_instance_id, "instance ID survives restart")
        check(config_endpoint(db_path) == NEW_ADDRESS, "verified endpoint survives restart")
        check(read_json(secrets_path) == stored_secrets, "scoped credential file survives restart")
        observations_restart = observations_by_target(snapshot_restart)
        check(lamp_power_target in observations_restart, "restored capability observation exists after restart", str(observations_restart.keys()))
        check(
            observations_restart[lamp_power_target]["quality"] == "confirmed",
            "restarted instance refreshes confirmed readings",
            str(observations_restart[lamp_power_target]),
        )

        # Duplicate announcements on rescan after restart do not duplicate devices.
        rpc.scan("req-scan-restart")
        time.sleep(0.2)
        snapshot_after_scan = rpc.snapshot("req-snap-restart-scan")
        check(
            snapshot_device_map(snapshot_after_scan) == ids_after_bulb,
            "duplicate announcements after restart keep one device per Hue resource",
            str(snapshot_after_scan["devices"]),
        )
        observations_after_scan = observations_by_target(snapshot_after_scan)
        result = send_command(
            rpc,
            "req-cmd-restart",
            command_body(
                "cmd-after-restart",
                lamp_brightness_target,
                65,
                snapshot_after_scan["epoch"],
                observations_after_scan[lamp_brightness_target]["revision"],
            ),
        )
        check(result["status"] == "confirmed", "paired light remains controllable after restart", str(result))
        state = read_json(state_path)
        check(state["writes"] == 6, "post-restart command increments persisted write count", str(state["writes"]))
        check_secret_and_logs(secret_value, tmpdir, db_path, log_path)

        connections.remove(conn)
        conn.close()
        code = stop_homed(process, log_handle)
        process = None
        log_handle = None
        check(code == 0, "homed exits cleanly after restart", f"exit code {code}")

        print("[PASS] Stage 2 exit test completed", flush=True)
        return 0
    except Exception as exc:
        print(f"[FAIL] Stage 2 exit test failed: {exc}", flush=True)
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

#!/usr/bin/env python3
"""Stage 5 exit test for homed (private Space and outbound connector).

Proves the section 12 Stage 5 exit criteria against the real built binary with
deterministic simulated Hue and Daikin devices, a file-driven clock, a Python
fake connector speaking the replication protocol over remote.sock, and a local
owner RPC over local.sock. No real equipment or network is used.

Standard library only; deterministic; offline. Temporary directories are
removed in a finally block.
"""

import base64
import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

from harness_db import open_readonly

REPO = Path(__file__).resolve().parent.parent
HOMED = REPO / "zig-out" / "bin" / "homed"

UTC_BASE = 1_700_000_000_000
MONO_BASE = 1_000
ORIGIN = "https:" + "//" + "home-space.hf.space"
RP_ID = "home-space.hf.space"
PRINCIPAL = "local-owner"
CREDENTIAL = "remote-passkey-1"
HUE_CREDENTIAL = "stage5-fixture-credential"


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


def recv_frame(conn, timeout=10.0):
    conn.settimeout(timeout)
    prefix = recv_exact(conn, 4)
    length = struct.unpack(">I", prefix)[0]
    if length == 0 or length > 262144:
        raise ValueError(f"invalid frame length {length}")
    return json.loads(recv_exact(conn, length).decode("utf-8"))


def recv_frames(conn, deadline, stop_kind=None):
    """Collect frames until deadline or stop_kind seen. Returns list."""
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


class LocalRpc:
    def __init__(self, conn):
        self.conn = conn

    def request(self, request_id, kind, body):
        send_frame(self.conn, {"v": 1, "kind": kind, "request_id": request_id, "body": body})
        return recv_frame(self.conn)

    def snapshot(self, request_id="req-snapshot"):
        frame = self.request(request_id, "snapshot", {
            "snapshot_id": "snap-request", "part": 1, "final": True, "epoch": "request",
            "revision": "0", "areas": [], "devices": [], "descriptors": [], "observations": [],
        })
        if frame.get("kind") == "error":
            raise ExitTestFailure(f"snapshot error: {frame.get('body')}")
        if frame.get("kind") != "snapshot":
            raise ExitTestFailure(f"unexpected snapshot frame: {frame}")
        return frame["body"]

    def command(self, command_id, target, value, epoch, revision, request_id):
        frame = self.request(request_id, "command", {
            "command_id": command_id, "target": target, "value": value,
            "expected_epoch": epoch, "expected_revision": revision,
        })
        if frame.get("kind") == "error":
            raise ExitTestFailure(f"command error: {frame.get('body')}")
        if frame.get("kind") != "result":
            raise ExitTestFailure(f"unexpected command response: {frame}")
        return frame["body"]

    def remote(self, action, body, request_id):
        frame = self.request(request_id, "remote", dict(body, action=action))
        if frame.get("kind") == "error":
            return ("error", frame.get("body"))
        if frame.get("kind") != "remote":
            raise ExitTestFailure(f"unexpected remote response: {frame}")
        return ("ok", frame["body"])

    def remote_status(self, request_id="req-rstatus"):
        kind, body = self.remote("status", {}, request_id)
        if kind == "error":
            raise ExitTestFailure(f"status error: {body}")
        return body

    def set_targets(self, enabled, targets, request_id="req-rset"):
        kind, body = self.remote("set_targets", {"enabled": enabled, "targets": targets}, request_id)
        if kind == "error":
            raise ExitTestFailure(f"set_targets error: {body}")
        return body

    def challenge(self, scope, origin=ORIGIN, rp_id=RP_ID, request_id="req-rchal"):
        kind, body = self.remote("challenge", {
            "principal": PRINCIPAL, "credential_id": CREDENTIAL,
            "origin": origin, "rp_id": rp_id, "scope": scope,
        }, request_id)
        if kind == "error":
            return ("error", body)
        return ("ok", body)

    def verify_result(self, challenge_id, verified=True, credential_id=CREDENTIAL,
                      origin=ORIGIN, rp_id=RP_ID, user_verification=True,
                      fingerprint=None, request_id="req-rver"):
        if fingerprint is None:
            fingerprint = hashlib.sha256(credential_id.encode()).hexdigest()
        kind, body = self.remote("verify_result", {
            "challenge_id": challenge_id, "verified": verified, "credential_id": credential_id,
            "origin": origin, "rp_id": rp_id, "user_verification": user_verification,
            "fingerprint": fingerprint,
        }, request_id)
        if kind == "error":
            return ("error", body)
        return ("ok", body)

    def revoke(self, grant_id, request_id="req-rrev"):
        kind, body = self.remote("revoke", {"grant_id": grant_id}, request_id)
        if kind == "error":
            raise ExitTestFailure(f"revoke error: {body}")
        return body

    def kill_switch(self, engage, request_id="req-rkill"):
        kind, body = self.remote("kill_switch", {"engage": engage}, request_id)
        if kind == "error":
            raise ExitTestFailure(f"kill_switch error: {body}")
        return body


class Connector:
    def __init__(self, conn):
        self.conn = conn
        self.epoch = None
        self.revision = None
        self.targets = {}
        self.snapshot_parts = []

    def handshake(self, timeout=10.0):
        deadline = time.monotonic() + timeout
        frames = recv_frames(self.conn, deadline, stop_kind="snapshot_end")
        self.epoch = None
        self.revision = None
        self.targets.clear()
        self.snapshot_parts.clear()
        snapshot_id = None
        for frame in frames:
            kind = frame.get("kind")
            body = frame.get("body", {})
            if kind == "hello":
                self.epoch = body.get("epoch")
                self.revision = body.get("revision")
            elif kind == "snapshot_part":
                self.snapshot_parts.append(frame)
                snapshot_id = body.get("snapshot_id")
                for obs in body.get("observations", []):
                    self.targets[obs["target"]] = obs.get("revision")
            elif kind == "snapshot_end":
                if body.get("parts") != len(self.snapshot_parts):
                    raise ExitTestFailure("snapshot_end parts mismatch")
                if snapshot_id and body.get("snapshot_id") != snapshot_id:
                    raise ExitTestFailure("snapshot_end id mismatch")
        if not self.epoch:
            raise ExitTestFailure("no hello frame received")
        if not self.snapshot_parts or frames[-1].get("kind") != "snapshot_end":
            raise ExitTestFailure("incomplete snapshot")
        end = frames[-1]["body"]
        if end["epoch"] != self.epoch or end["revision"] != self.revision:
            raise ExitTestFailure("snapshot_end cursor does not match hello")
        self.send("ack", {"epoch": self.epoch, "revision": self.revision})
        return frames

    def send(self, kind, body, request_id=None):
        if request_id is None:
            request_id = f"conn-{kind}-{int(time.monotonic() * 1000)}"
        send_frame(self.conn, {"v": 1, "kind": kind, "request_id": request_id, "body": body})

    def wait_for(self, predicate, timeout=10.0):
        deadline = time.monotonic() + timeout
        self.conn.settimeout(0.2)
        while time.monotonic() < deadline:
            try:
                frame = recv_frame(self.conn, timeout=max(0.05, deadline - time.monotonic()))
            except (socket.timeout, TimeoutError):
                continue
            except ConnectionError:
                return None
            if predicate(frame):
                return frame
        return None

    def wait_result(self, command_id, timeout=10.0, *, terminal=False):
        return self.wait_for(lambda f: f.get("kind") == "result"
                             and f["body"].get("command_id") == command_id
                             and (not terminal or f["body"]["status"] not in ("accepted", "submitted")), timeout)

    def wait_grant(self, timeout=10.0):
        return self.wait_for(lambda f: f.get("kind") == "authorize" and f["body"].get("phase") == "grant", timeout)

    def command(self, grant_id, freshness_token, command_id, target, value, epoch, revision):
        self.send("command", {
            "grant_id": grant_id, "freshness_token": freshness_token, "command_id": command_id,
            "target": target, "value": value, "expected_epoch": epoch, "expected_revision": revision,
        })


def write_clock(path, mono_ms, utc_ms):
    atomic_write_json(path, {"mono_ms": mono_ms, "utc_ms": utc_ms})


def sim_state():
    return {
        "version": 1,
        "writes": 0,
        "hue": {
            "bridge_name": "Stage5 Bridge",
            "lights": [
                {"id": "lamp-1", "device_id": "dev-hue-color-1", "name": "Hall lamp",
                 "on": False, "brightness": 50, "mirek": 350, "xy": [0.4573, 0.41]}
            ],
            "sensors": [],
        },
        "daikin": {
            "writes": 0,
            "unit": {
                "model": "FTXM25R", "firmware": "1.2.3", "controller": "BRP069B41",
                "outdoor_group": "OUT-1", "power": False, "mode": "off", "target_tenths": 220,
                "fan": "auto", "measured_tenths": 215, "active": False, "lockout": False,
                "protect": "none", "shum": 0, "dt1": "22.0", "dt2": "M", "dt3": "22.0",
                "dt4": "22.0", "dh1": 0, "dh2": 0, "dh3": 0, "dh4": 0, "swing": "off", "f_rate": 0,
            },
            "group_mode": "off",
            "members": [
                {"unit_id": "unit-living", "room": "Living room", "mode": "off"},
                {"unit_id": "unit-bed", "room": "Bedroom", "mode": "off"},
            ],
            "faults": [],
        },
    }


def daikin_config():
    return [{
        "integration": "daikin",
        "external_id": "unit-living",
        "endpoint": "192.0.2.20",
        "port": 80,
        "settings": {
            "protocol": "local_lan", "model": "FTXM25R", "firmware": "1.2.3",
            "controller": "BRP069B41", "outdoor_group": "OUT-1", "room": "Living room",
            "enabled": True, "min_temperature": 160, "max_temperature": 240,
            "local_opt_in": True,
            "group_members": [
                {"unit_id": "unit-living", "room": "Living room", "outdoor_group": "OUT-1"},
                {"unit_id": "unit-bed", "room": "Bedroom", "outdoor_group": "OUT-1"},
            ],
        },
    }, {
        "integration": "hue",
        "external_id": "001788fffe123456",
        "endpoint": "192.0.2.10",
        "port": 443,
        "secret_scope": "hue",
        "secret_key": "clip_v2",
        "settings": {"bridgeid": "001788fffe123456"},
    }]


def check_filtered_snapshot(frames, config):
    # Inspect the wire payload, not the connector's reduced target/revision map.
    fields = {
        "devices": {"id", "instance_id", "name", "area_id", "available"},
        "descriptors": {"device_id", "target", "kind", "unit", "access", "min", "max",
                        "step", "precision", "enum_values"},
        "observations": {"device_id", "target", "value", "quality", "observed_utc_ms",
                         "revision", "desired", "pending_command_id"},
    }
    for collection, allowed in fields.items():
        check(any(frame["body"][collection] for frame in frames)
              and all(row.keys() <= allowed for frame in frames for row in frame["body"][collection]),
              f"filtered snapshot contains only public {collection} fields")

    # A private value can also leak inside an otherwise allowed name or value.
    blob = json.dumps(frames).casefold()
    check(not any(marker in blob for marker in (
        HUE_CREDENTIAL, CREDENTIAL, "clip_v2", "credential", "secret", "passkey", "token",
    )), "filtered projection carries no credential material")
    check(all(instance["endpoint"] not in blob and instance["external_id"] not in blob for instance in config)
          and not any(marker in blob for marker in (
              "eth0", "address", "endpoint", "network_identifier", "raw_inventory",
          )), "filtered projection carries no raw addresses or bridge identifiers")
    # No rooms are assigned in this fixture; local administrative areas and
    # functions must not appear as rooms, device links or nested metadata.
    check(all(frame["body"]["areas"] == [] for frame in frames)
          and all(device.get("area_id") is None for frame in frames for device in frame["body"]["devices"])
          and not any(marker in blob for marker in ("admin", "setup", "discovery", "pairing", "rules", "grants")),
          "filtered projection carries no local administration areas")


def db_capabilities(db_path):
    conn = open_readonly(db_path, timeout=5.0)
    try:
        rows = conn.execute(
            "SELECT lower(hex(c.id)), c.kind, i.integration, d.external_device_id, c.endpoint "
            "FROM capabilities c JOIN devices d ON c.device_id = d.id "
            "JOIN instances i ON d.instance_id = i.id;"
        ).fetchall()
    finally:
        conn.close()
    return rows


def sim_writes(state_path):
    state = json.loads(state_path.read_text(encoding="utf-8"))
    return state.get("writes", 0)


def fresh_readback(observation, expected, prior_revision, issued_utc_ms):
    return (type(observation["value"]) is type(expected)
            and observation["value"] == expected
            and observation["quality"] == "confirmed"
            and int(observation["revision"]) > int(prior_revision)
            and observation["observed_utc_ms"] >= issued_utc_ms
            and observation.get("pending_command_id") is None)


def start_homed(tmpdir, config_path, state_path, clock_path, secrets_path, phase):
    phase_dir = tmpdir / phase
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
        "--refresh-ms", "600000",
        "--reconcile-ms", "600000",
        "--remote-origin", ORIGIN,
        "--remote-rp-id", RP_ID,
    ]
    proc = subprocess.Popen(command, cwd=str(REPO), env=env, stdout=log_handle, stderr=subprocess.STDOUT)
    return proc, sock_dir / "remote.sock", sock_dir / "local.sock", log_path, log_handle, db_path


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


def main():
    if not HOMED.exists():
        print(f"[FAIL] missing homed binary at {HOMED}; run zig build first", flush=True)
        return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="stage5-exit-"))
    processes = []
    log_handles = []
    connections = []
    try:
        config_path = tmpdir / "config.json"
        state_path = tmpdir / "sim-state.json"
        clock_path = tmpdir / "sim-clock.json"
        secrets_path = tmpdir / "homed.secrets"
        config = daikin_config()
        atomic_write_json(config_path, config)
        atomic_write_json(state_path, sim_state())
        write_clock(clock_path, MONO_BASE, UTC_BASE)
        atomic_write_json(secrets_path, {"hue:clip_v2": HUE_CREDENTIAL})

        # ---- Phase 1: read-only deploy over remote.sock ----
        proc, remote_path, local_path, log_path, log_handle, db_path = start_homed(
            tmpdir, config_path, state_path, clock_path, secrets_path, "phase1")
        processes.append(proc)
        log_handles.append(log_handle)

        connector_conn = connect_ipc(proc, remote_path, log_path)
        connections.append(connector_conn)
        connector = Connector(connector_conn)
        connector.handshake()
        epoch1 = connector.epoch
        check(epoch1 and epoch1.startswith("boot-"), "read-only handshake produced a boot epoch", str(epoch1))

        check_filtered_snapshot(connector.snapshot_parts, config)

        local_conn = connect_ipc(proc, local_path, log_path)
        connections.append(local_conn)
        local = LocalRpc(local_conn)
        status = local.remote_status()
        check(status["enabled"] is False, "remote control starts disabled", str(status))
        check(status["kill_switch"] is False, "kill switch starts clear", str(status))
        check(status["connector_connected"] is True, "connector is connected", str(status))
        check(status["grants"] == [], "no grants exist before authorization", str(status))

        caps = db_capabilities(db_path)
        light_power = next((hex_id for hex_id, kind, integration, name, endpoint in caps
                            if integration == "hue" and kind == "power"), None)
        daikin_mode = next((hex_id for hex_id, kind, integration, name, endpoint in caps
                            if integration == "daikin" and kind == "climate_mode"), None)
        daikin_temp = next((hex_id for hex_id, kind, integration, name, endpoint in caps
                            if integration == "daikin" and kind == "target_temperature"), None)
        check(light_power and daikin_mode and daikin_temp, "resolved light and Daikin targets", str(caps))

        # Command while remote disabled is denied with zero driver writes.
        writes_before = sim_writes(state_path)
        connector.command("0" * 32, "0" * 32, "cmd-stage5-denied", light_power, True, epoch1, "0")
        denied = connector.wait_result("cmd-stage5-denied")
        check(denied is not None and denied["body"]["status"] in ("rejected", "expired"),
              "command while remote disabled is denied", str(denied))
        check(sim_writes(state_path) == writes_before, "denied remote command performs no write",
              str(sim_writes(state_path)))

        # ---- Phase 2: enable scoped targets and run authorized commands ----
        local.set_targets(True, [
            {"target": light_power, "allowed_values": [True, False]},
            {"target": daikin_mode, "allowed_values": ["heat", "off"]},
            {"target": daikin_temp, "allowed_values": [160, 240]},
        ])
        status = local.remote_status()
        check(status["enabled"] is True, "remote control enabled by owner", str(status))
        check(len(status["targets"]) == 3, "three targets approved", str(status))

        chal_kind, chal = local.challenge([light_power, daikin_mode, daikin_temp])
        check(chal_kind == "ok", "challenge issued", str(chal))
        check(chal["origin"] == ORIGIN and chal["rp_id"] == RP_ID, "board challenge is bound to the Space")
        challenge_id = chal["challenge_id"]
        challenge_b64 = chal["challenge_b64"]
        raw_challenge = base64.b64decode(challenge_b64, validate=True)
        check(len(raw_challenge) == 32 and base64.b64encode(raw_challenge).decode() == challenge_b64,
              "challenge_b64 is the standard padded encoding of 32 bytes")

        ver_kind, ver = local.verify_result(challenge_id)
        check(ver_kind == "ok", "verify_result created a grant", str(ver))
        grant_id = ver["grant_id"]

        grant_frame = connector.wait_grant()
        check(grant_frame is not None, "connector received the authorize grant", str(grant_frame))
        grant_body = grant_frame["body"]
        freshness_token = grant_body["freshness_token"]
        check(grant_body["grant_id"] == grant_id, "grant id matches local result", str(grant_body))
        check(grant_body["principal_id"] == PRINCIPAL, "grant is bound to the verified local owner")
        for field, value in (("challenge_id", challenge_id), ("grant_id", grant_id), ("freshness_token", freshness_token)):
            check(len(value) == 32 and all(c in "0123456789abcdef" for c in value), f"{field} is lowercase hex32")

        def confirmed_command(command_id, target, value, offset_ms):
            # The local snapshot RPC makes homed sample the new clock before
            # the connector can issue the command, even in the same I/O tick.
            write_clock(clock_path, MONO_BASE + offset_ms, UTC_BASE + offset_ms)
            before = local.snapshot(f"before-{command_id}")
            prior = next(obs for obs in before["observations"] if obs["target"] == target)
            revision = prior["revision"]
            writes_before = sim_writes(state_path)
            connector.command(grant_id, freshness_token, command_id, target, value, epoch1, revision)
            result = connector.wait_result(command_id, terminal=True)
            check(result is not None and result["body"]["status"] == "confirmed",
                  f"{command_id} confirmed by the board", str(result))
            after = local.snapshot(f"after-{command_id}")
            reported = next(obs for obs in after["observations"] if obs["target"] == target)
            check(fresh_readback(reported, value, revision, UTC_BASE + offset_ms),
                  f"{command_id} has fresh confirmed readback", str(reported))
            check(sim_writes(state_path) == writes_before + 1, f"{command_id} performed exactly one write")
            return result, revision

        light_result, light_revision = confirmed_command("cmd-stage5-light", light_power, True, 1000)

        # Repeat identical command_id returns the stored outcome without a new write.
        writes_before = sim_writes(state_path)
        connector.command(grant_id, freshness_token, "cmd-stage5-light", light_power, True, epoch1, light_revision)
        replay = connector.wait_result("cmd-stage5-light")
        check(replay is not None and replay["body"]["status"] == light_result["body"]["status"],
              "replayed command_id returns stored outcome", str(replay))
        check(sim_writes(state_path) == writes_before, "replayed command_id performs no extra write",
              str(sim_writes(state_path)))

        # Authorized Daikin Heat then Off, confirmed through readback.
        confirmed_command("cmd-stage5-heat", daikin_mode, "heat", 2000)
        confirmed_command("cmd-stage5-off", daikin_mode, "off", 3000)

        # ---- Phase 3: adversarial denials, zero driver writes ----
        writes_before = sim_writes(state_path)

        # Stolen freshness token.
        connector.command(grant_id, "f" * 32, "cmd-stage5-stolen", light_power, False, epoch1, "0")
        stolen = connector.wait_result("cmd-stage5-stolen")
        check(stolen is not None and stolen["body"]["status"] in ("rejected", "expired"),
              "stolen freshness token is denied", str(stolen))

        # Wrong origin on challenge.
        wrong_origin = local.challenge([light_power], origin="https:" + "//evil.example")
        check(wrong_origin[0] == "error", "wrong origin challenge is denied", str(wrong_origin))

        # Disallowed target.
        sensor_target = next((hex_id for hex_id, kind, integration, name, endpoint in caps
                              if kind not in ("power", "climate_mode", "target_temperature")), None)
        if sensor_target:
            connector.command(grant_id, freshness_token, "cmd-stage5-disallowed", sensor_target, True, epoch1, "0")
            disallowed = connector.wait_result("cmd-stage5-disallowed")
            check(disallowed is not None and disallowed["body"]["status"] == "rejected",
                  "disallowed target is denied", str(disallowed))

        # Widened temperature range outside the approved interval.
        connector.command(grant_id, freshness_token, "cmd-stage5-wide", daikin_temp, 999, epoch1, "0")
        wide = connector.wait_result("cmd-stage5-wide")
        check(wide is not None and wide["body"]["status"] == "rejected",
              "widened temperature range is denied", str(wide))

        # Stale revision.
        connector.command(grant_id, freshness_token, "cmd-stage5-stale", light_power, True, epoch1, "999999")
        stale = connector.wait_result("cmd-stage5-stale")
        check(stale is not None and stale["body"]["status"] in ("rejected", "conflict"),
              "stale revision is denied", str(stale))

        check(sim_writes(state_path) == writes_before, "adversarial denials performed no writes",
              str(sim_writes(state_path)))

        # ---- Phase 4: revoke, kill switch, restart, resync ----
        # Revoke the live grant; subsequent command is denied.
        local.revoke(grant_id)
        connector.command(grant_id, freshness_token, "cmd-stage5-revoked", light_power, True, epoch1, "0")
        revoked = connector.wait_result("cmd-stage5-revoked")
        check(revoked is not None and revoked["body"]["status"] == "rejected",
              "revoked grant command is denied", str(revoked))

        # Kill switch stops the connector channel and invalidates grants; local rules keep running.
        local.kill_switch(True)
        status = local.remote_status()
        check(status["kill_switch"] is True, "kill switch engaged", str(status))
        check(status["connector_connected"] is False, "kill switch stopped the connector", str(status))
        check(status["grants"] == [], "kill switch invalidated grants", str(status))
        for enabled in (False, True):
            kind, body = local.remote("set_targets", {"enabled": enabled, "targets": []}, f"locked-{enabled}")
            check(kind == "error", f"kill switch blocks policy changes with enabled={enabled}", str(body))
        check(local.remote_status() == status, "policy changes cannot release the kill switch or clear targets")
        # Local snapshot still works (local control plane unaffected).
        local.snapshot("req-snapshot-after-kill")

        code = stop_homed(proc, log_handle)
        check(code == 0, "homed exits cleanly after kill switch phase", f"exit code {code}")

        # Restart: in-memory grants are gone, new epoch, snapshot recovery works.
        proc2, remote_path2, local_path2, log_path2, log_handle2, db_path2 = start_homed(
            tmpdir, config_path, state_path, clock_path, secrets_path, "phase2")
        processes.append(proc2)
        log_handles.append(log_handle2)
        connector2_conn = connect_ipc(proc2, remote_path2, log_path2)
        connections.append(connector2_conn)
        connector2 = Connector(connector2_conn)
        connector2.handshake()
        check_filtered_snapshot(connector2.snapshot_parts, config)
        check(connector2.epoch and connector2.epoch != epoch1, "restart produced a new epoch",
              f"{epoch1} -> {connector2.epoch}")
        local2_conn = connect_ipc(proc2, local_path2, log_path2)
        connections.append(local2_conn)
        local2 = LocalRpc(local2_conn)
        status2 = local2.remote_status()
        check(status2["grants"] == [], "restart cleared in-memory grants", str(status2))
        check(status2["enabled"] is False, "restart keeps remote control disabled by default", str(status2))

        # Sleep/disconnect simulation: resync with a stale epoch forces a full snapshot fallback.
        current_epoch = connector2.epoch
        connector2.send("resync", {"reason": "stale_epoch", "last_epoch": "boot-stale", "last_revision": "0"})
        connector2.handshake(timeout=5.0)
        check(connector2.epoch == current_epoch, "stale-epoch resync returns the current snapshot")
        check_filtered_snapshot(connector2.snapshot_parts, config)

        code = stop_homed(proc2, log_handle2)
        check(code == 0, "homed exits cleanly after restart phase", f"exit code {code}")

        print("[PASS] Stage 5 exit test completed", flush=True)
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
        print(f"homed process statuses: {[p.poll() for p in processes]}", flush=True)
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

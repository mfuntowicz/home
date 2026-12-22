#!/usr/bin/env python3
"""Stage 3 exit test for homed (local rules and history).

Proves the section 12 Stage 3 exit criteria against the real built binary with
deterministic simulated Hue devices, a file-driven clock, a capability stimulus
file, and stored-cause explanations:

- Configure and persist the hallway rule (motion true + lux < 40 -> lamp on;
  release when motion is false for 120 s).
- Motion true and low lux turns the lamp on through the shared command pipeline;
  the decision, cause chain, correlation and confirmed command are stored.
- Motion false arms a persisted UTC release timer with skip_missed.
- Fresh motion cancels the pending release even when illuminance rises above
  the threshold (condition_false path).
- Fresh absence for 120 s fires the release and turns the lamp off.
- A human IPC command cancels rule ownership and the pending release so the
  release does not fire after its original deadline.
- Stale and unavailable occupancy injected through the stimulus file never
  count as absence and never fire the release.
- An explicit persisted override suppresses rule actions with skipped_override
  and manual_override, including after a restart.
- Power loss (SIGKILL) mid-release skips the missed physical action after
  restart, clears the timer and restores state, rules, overrides and causes.
- `homed explain` prints every resulting action linked to stored causes,
  including --rule, --correlation and --event filters.
- History maintenance builds summaries and purges expired raw telemetry in
  bounded batches while preserving archive tables and semantic history.

Standard library only; deterministic; offline. Cleans up all temporary files.
"""

import json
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
ZIG = Path.home() / ".zig" / "latest" / "zig"
HOMED = REPO / "zig-out" / "bin" / "homed"

BRIDGE_ID = "001788fffe123456"
UTC_BASE = 1_700_000_000_000
MONO_BASE = 1_000
RELEASE_MS = 120_000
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
        self.snapshot_counter = 0

    def request(self, request_id, kind, body):
        send_frame(self.conn, {
            "v": 1,
            "kind": kind,
            "request_id": request_id,
            "body": body,
        })
        return recv_frame(self.conn)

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

    def discovery_candidates(self, request_id="req-candidates"):
        frame = self.request(request_id, "discovery", {"action": "candidates", "candidates": []})
        if frame.get("kind") != "discovery":
            raise ExitTestFailure(f"candidates request failed: {frame}")
        body = frame["body"]
        if body.get("action") != "candidates":
            raise ExitTestFailure(f"unexpected candidates body: {body}")
        return body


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
    print(f"[FAIL] timed out waiting for {label}: last={last_value!r}", flush=True)
    raise ExitTestFailure(f"timed out waiting for {label}: last={last_value!r}")


def initial_sim_state(lamp_on=False, motion=False, motion_valid=True, lux=10):
    return {
        "version": 1,
        "writes": 0,
        "hue": {
            "bridge_name": "Stage3 Bridge",
            "lights": [{
                "id": "lamp-1",
                "device_id": "dev-lamp-1",
                "name": "Hall lamp",
                "on": lamp_on,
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
                    "motion": motion,
                    "motion_valid": motion_valid,
                },
                {
                    "kind": "light_level",
                    "id": "lux-1",
                    "device_id": "dev-motion-1",
                    "name": "Hall lux",
                    "light_level": lux,
                },
            ],
        },
    }


def prepare_instance(base, overrides=None):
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
    config_path = base / "config.json"
    secrets_path = base / "secrets.json"
    state_path = base / "sim-state.json"
    clock_path = base / "sim-clock.json"
    stimulus_path = base / "stimulus.json"
    rules_path = base / "rules.json"
    db_path = base / "home.db"
    atomic_write_json(config_path, config)
    atomic_write_json(secrets_path, {"hue:clip_v2": "stage3-fixture-credential"})
    atomic_write_json(state_path, initial_sim_state())
    atomic_write_json(clock_path, {"mono_ms": MONO_BASE, "utc_ms": UTC_BASE})
    atomic_write_json(stimulus_path, {"seq": 0, "ops": []})
    wrapper = {"rules": [HALLWAY_RULE]}
    if overrides:
        wrapper["overrides"] = overrides
    atomic_write_json(rules_path, wrapper)
    return {
        "base": base,
        "config": config_path,
        "secrets": secrets_path,
        "state": state_path,
        "clock": clock_path,
        "stimulus": stimulus_path,
        "rules": rules_path,
        "db": db_path,
        "sock": base / "run" / "local.sock",
        "log": base / "homed.log",
    }


def start_homed(paths):
    sock_dir = paths["base"] / "run"
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("HOME_SECRET") or key.startswith("HOME_SIM") or key.startswith("HOME_RULES") or key.startswith("HOME_HISTORY") or key in (
            "HOME_SOCKET_DIR",
            "HOME_DB",
            "HOME_CONFIG",
            "HOME_SECRETS",
            "HOME_REFRESH_MS",
            "HOME_RECONCILE_MS",
            "HOME_INTERFACES",
            "HOME_DISCOVERY_ANNOUNCEMENTS",
            "HOME_SIMULATE_BLUEZ",
            "HOME_BLE_ADAPTERS",
        ):
            env.pop(key, None)
    log_handle = open(paths["log"], "ab")
    command = [
        str(HOMED),
        "--socket-dir", str(sock_dir),
        "--db", str(paths["db"]),
        "--config", str(paths["config"]),
        "--secrets", str(paths["secrets"]),
        "--simulator-state", str(paths["state"]),
        "--sim-clock", str(paths["clock"]),
        "--sim-stimulus", str(paths["stimulus"]),
        "--rules", str(paths["rules"]),
        "--refresh-ms", "1000",
        "--reconcile-ms", "600000",
        "--history-summary-ms", "1000",
        "--history-purge-ms", "1000",
    ]
    proc = subprocess.Popen(
        command,
        cwd=str(REPO),
        env=env,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
    )
    return proc, log_handle


def stop_homed(proc, log_handle, conn=None, kill=False):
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
    if kill:
        proc.kill()
    else:
        proc.send_signal(signal.SIGTERM)
    try:
        return proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait(timeout=5)


def db_connect(db_path):
    return sqlite3.connect(str(db_path), timeout=10.0)


def db_scalar(db_path, sql, params=()):
    conn = db_connect(db_path)
    try:
        row = conn.execute(sql, params).fetchone()
        return row[0] if row else None
    finally:
        conn.close()


def db_cap_map(db_path):
    conn = db_connect(db_path)
    try:
        rows = conn.execute("SELECT endpoint, kind, lower(hex(id)) FROM capabilities WHERE tombstoned = 0;").fetchall()
    finally:
        conn.close()
    return {(endpoint, kind): cap_id for endpoint, kind, cap_id in rows}


def decision_events(db_path):
    conn = db_connect(db_path)
    try:
        rows = conn.execute(
            "SELECT id, utc_ms, actor, cause_event_id, correlation_id, payload_redacted_json "
            "FROM events WHERE kind = 'rule_decision' ORDER BY id;"
        ).fetchall()
    finally:
        conn.close()
    result = []
    for row_id, utc_ms, actor, cause_event_id, correlation, payload_text in rows:
        try:
            payload = json.loads(payload_text)
        except Exception:
            payload = {}
        result.append({
            "id": row_id,
            "utc_ms": utc_ms,
            "actor": actor,
            "cause_event_id": cause_event_id,
            "correlation": correlation,
            "payload": payload,
        })
    return result


def timer_rows(db_path):
    conn = db_connect(db_path)
    try:
        return conn.execute(
            "SELECT id, owner, rule_id, due_utc_ms, restart_behavior, target_revision, definition_json "
            "FROM timers ORDER BY id;"
        ).fetchall()
    finally:
        conn.close()


def state_snapshot(paths):
    return read_json(paths["state"])


def lamp_on(paths):
    return state_snapshot(paths)["hue"]["lights"][0]["on"]


def sim_writes(paths):
    return int(state_snapshot(paths)["writes"])


def mutate_state(paths, lamp=None, motion=None, motion_valid=None, lux=None):
    state = state_snapshot(paths)
    light = state["hue"]["lights"][0]
    if lamp is not None:
        light["on"] = bool(lamp)
    for sensor in state["hue"]["sensors"]:
        if sensor["id"] == "motion-1":
            if motion is not None:
                sensor["motion"] = bool(motion)
            if motion_valid is not None:
                sensor["motion_valid"] = bool(motion_valid)
        elif sensor["id"] == "lux-1":
            if lux is not None:
                sensor["light_level"] = int(lux)
    atomic_write_json(paths["state"], state)


def write_clock(paths, utc_ms):
    mono_ms = MONO_BASE + (utc_ms - UTC_BASE)
    atomic_write_json(paths["clock"], {"mono_ms": mono_ms, "utc_ms": utc_ms})


def advance(paths, utc_ms, lamp=None, motion=None, motion_valid=None, lux=None):
    # Advance the simulated clock first; a tick that observes the old state at
    # the new time only refreshes the baseline, then the state change applies
    # at the same UTC time with a newer receipt order.
    write_clock(paths, utc_ms)
    if any(value is not None for value in (lamp, motion, motion_valid, lux)):
        mutate_state(paths, lamp=lamp, motion=motion, motion_valid=motion_valid, lux=lux)


def write_stimulus(paths, seq, ops):
    atomic_write_json(paths["stimulus"], {"seq": seq, "ops": ops})


def wait_snapshot_ready(rpc, paths, timeout=15.0):
    def ready():
        snapshot = rpc.snapshot()
        caps = db_cap_map(paths["db"])
        if not caps:
            return None
        targets = set(item["target"] for item in snapshot["observations"])
        if all(caps.get(key) in targets for key in (("lamp-1", "power"), ("motion-1", "motion"), ("lux-1", "illuminance"))):
            return snapshot
        return None

    return wait_until(ready, timeout, "snapshot capabilities and observations")


def wait_latest_bool(paths, cap_id_hex, expected, utc_ms, timeout=15.0):
    cap_blob = bytes.fromhex(cap_id_hex)

    def observed():
        conn_db = db_connect(paths["db"])
        try:
            row = conn_db.execute(
                "SELECT reported_bool, observed_utc_ms FROM latest WHERE capability_id = ?;",
                (cap_blob,),
            ).fetchone()
        finally:
            conn_db.close()
        if row is None:
            return False
        value, observed_utc_ms = row
        return value == (1 if expected else 0) and observed_utc_ms >= utc_ms

    wait_until(observed, timeout, f"latest observation {cap_id_hex}={expected} at utc {utc_ms}")


def last_history_built(paths):
    return db_scalar(paths["db"], "SELECT last_build_utc_ms FROM history_counters WHERE id = 1;") or 0


def wait_history_processed(paths, utc_ms, timeout=15.0):
    wait_until(
        lambda: last_history_built(paths) >= utc_ms,
        timeout,
        f"history maintenance at utc {utc_ms}",
    )


def send_command(rpc, request_id, target, value, epoch, revision, command_id):
    body = {
        "command_id": command_id,
        "target": target,
        "value": value,
        "expected_epoch": epoch,
        "expected_revision": revision,
    }
    frame = rpc.request(request_id, "command", body)
    if frame.get("kind") == "error":
        raise ExitTestFailure(f"command error: {frame.get('body')}")
    if frame.get("kind") != "result":
        raise ExitTestFailure(f"unexpected command response: {frame}")
    return frame["body"]


def run_explain(db_path, *args):
    result = subprocess.run(
        [str(HOMED), "explain", "--db", str(db_path), *args],
        cwd=str(REPO),
        text=True,
        capture_output=True,
        timeout=30,
    )
    return result


def install_archive_rows(db_path):
    conn = db_connect(db_path)
    try:
        sha = "0123456789abcdef" * 4
        conn.execute(
            "INSERT INTO archive_jobs "
            "(id, stream, day_utc, part, range_start_seq, range_end_seq, byte_length, row_count, "
            " sha256_hex, status, spool_path, receipt_json, created_utc_ms, updated_utc_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            ("stage3-archive", "events", "2026-12-21", 1, 0, 0, 12, 1, sha, "verified", "", '{"ok":true}', UTC_BASE, UTC_BASE),
        )
        conn.execute(
            "INSERT INTO archive_records (stream, kind, utc_ms, payload_json) VALUES (?, ?, ?, ?);",
            ("events", "history-test", UTC_BASE, '{"x":1}'),
        )
        conn.execute(
            "INSERT INTO archive_cursors (stream, commit_seq, updated_utc_ms) VALUES (?, ?, ?);",
            ("events", 1, UTC_BASE),
        )
        conn.commit()
    finally:
        conn.close()


def archive_counts(db_path):
    conn = db_connect(db_path)
    try:
        jobs = conn.execute(
            "SELECT count(*) FROM archive_jobs WHERE id = 'stage3-archive' AND status = 'verified' AND receipt_json = '{\"ok\":true}';"
        ).fetchone()[0]
        records = conn.execute(
            "SELECT count(*) FROM archive_records WHERE payload_json = '{\"x\":1}';"
        ).fetchone()[0]
        cursors = conn.execute(
            "SELECT count(*) FROM archive_cursors WHERE stream = 'events' AND commit_seq = 1;"
        ).fetchone()[0]
        return jobs, records, cursors
    finally:
        conn.close()


def observations_by_target(snapshot):
    return {item["target"]: item for item in snapshot["observations"]}


def main():
    if not ZIG.exists():
        print(f"[FAIL] missing Zig compiler at {ZIG}", flush=True)
        return 1
    if not HOMED.exists():
        print(f"[FAIL] missing homed binary at {HOMED}; run zig build first", flush=True)
        return 1

    tmpdir = None
    processes = []
    try:
        help_result = subprocess.run(
            [str(HOMED), "--help"], cwd=str(REPO), text=True, capture_output=True, timeout=30
        )
        help_text = (help_result.stdout or "") + (help_result.stderr or "")
        check(help_result.returncode == 0, "homed --help exits 0", help_text[-1000:])
        for flag in ("--rules", "--sim-clock", "--sim-stimulus", "--history-summary-ms", "--history-purge-ms", "HOME_RULES", "HOME_SIM_CLOCK", "HOME_SIM_STIMULUS", "HOME_HISTORY_SUMMARY_MS", "HOME_HISTORY_PURGE_MS", "homed explain"):
            check(flag in help_text, f"homed --help documents {flag}", help_text[-3000:])

        tmpdir = Path(tempfile.mkdtemp(prefix="stage3-exit-"))
        paths = prepare_instance(tmpdir / "main")
        process, log_handle = start_homed(paths)
        processes.append((process, log_handle))

        conn = connect_ipc(process, paths["sock"], paths["log"])
        rpc = Rpc(conn)
        snapshot = wait_snapshot_ready(rpc, paths)
        caps = db_cap_map(paths["db"])
        lamp_power_target = caps[("lamp-1", "power")]
        check(db_scalar(paths["db"], "SELECT count(*) FROM rules WHERE id = 'hallway' AND tombstoned = 0;") == 1,
              "hallway rule validates and persists in SQLite")
        check(db_scalar(paths["db"], "SELECT count(*) FROM timers;") == 0, "no timers exist at boot")

        # ------------------------------------------------------------------
        # 1. Motion true + lux below threshold -> lamp on with stored cause.
        # ------------------------------------------------------------------
        before_events = len(decision_events(paths["db"]))
        advance(paths, UTC_BASE + 5_000, motion=True, lux=10)
        wait_until(lambda: lamp_on(paths), 15, "rule turns hallway lamp on")
        edge = wait_until(
            lambda: (lambda evs: evs[-1] if len(evs) > before_events and evs[-1]["payload"].get("outcome") == "fired" else None)(decision_events(paths["db"])),
            15,
            "stored hallway edge decision",
        )
        edge_payload = edge["payload"]
        check(edge_payload.get("rule") == "hallway" and edge_payload.get("kind") == "edge",
              "stored decision identifies hallway edge trigger", str(edge_payload))
        check(edge_payload.get("conditions_met") is True and edge_payload.get("outcome") == "fired",
              "stored decision records condition result and fired outcome", str(edge_payload))
        check(edge_payload.get("cause_id", 0) > 0 and isinstance(edge_payload.get("cause_chain"), list),
              "stored decision records cause id and cause chain", str(edge_payload))
        check(len(edge_payload.get("correlation", "")) == 32,
              "stored decision records 128-bit correlation id", str(edge_payload))
        trigger = edge_payload.get("trigger", {})
        check(trigger.get("cap") == "motion-1" and trigger.get("value") is True and trigger.get("quality") == "confirmed",
              "stored trigger includes capability, value and quality", str(trigger))
        actions = edge_payload.get("actions", [])
        check(len(actions) == 1 and actions[0].get("cap") == "lamp-1" and actions[0].get("value") is True,
              "stored action records lamp target and value", str(actions))
        command_hex = actions[0].get("command")
        check(bool(command_hex) and actions[0].get("command_status") == "confirmed",
              "stored action records command id and confirmed outcome", str(actions))
        command_row = None
        conn_db = db_connect(paths["db"])
        try:
            command_row = conn_db.execute(
                "SELECT status, outcome_redacted_json FROM commands WHERE lower(hex(command_id)) = ?;",
                (command_hex,),
            ).fetchone()
        finally:
            conn_db.close()
        check(command_row is not None and command_row[0] == "confirmed",
              "rule command intent and confirmed outcome persist in commands table", str(command_row))
        check(lamp_on(paths), "simulated Hue lamp is physically on after rule action")

        # ------------------------------------------------------------------
        # 2. Motion false arms persisted UTC release timer with skip_missed.
        # ------------------------------------------------------------------
        advance(paths, UTC_BASE + 6_000, motion=False)
        timers = wait_until(
            lambda: (lambda rows: rows if len(rows) == 1 else None)(timer_rows(paths["db"])),
            15,
            "release timer persisted",
        )
        due_expected = UTC_BASE + 6_000 + RELEASE_MS
        check(timers[0][3] == due_expected,
              "release timer stores UTC deadline", f"{timers[0]} expected due {due_expected}")
        check(timers[0][4] == "skip_missed",
              "release timer persists skip_missed restart behavior", str(timers[0]))
        check("release" in timers[0][6],
              "release timer definition identifies release kind", str(timers[0]))
        check(lamp_on(paths), "lamp stays on while release timer is pending")

        # ------------------------------------------------------------------
        # 3. Fresh motion cancels release even when illuminance rises.
        # ------------------------------------------------------------------
        before_cancel = len(decision_events(paths["db"]))
        advance(paths, UTC_BASE + 10_000, motion=True, lux=90)
        cancel_decision = wait_until(
            lambda: (lambda evs: evs[-1] if len(evs) > before_cancel and evs[-1]["payload"].get("outcome") == "condition_false" else None)(decision_events(paths["db"])),
            15,
            "fresh motion condition_false decision",
        )
        check(cancel_decision["payload"].get("kind") == "edge",
              "fresh motion evaluated main edge conditions", str(cancel_decision["payload"]))
        wait_until(lambda: len(timer_rows(paths["db"])) == 0, 15, "release timer cancelled by fresh motion")
        check(lamp_on(paths), "lamp remains on after cancelled release")

        # ------------------------------------------------------------------
        # 4. Fresh absence for 120 s fires release and turns lamp off.
        # ------------------------------------------------------------------
        advance(paths, UTC_BASE + 11_000, motion=False)
        wait_latest_bool(paths, caps[("motion-1", "motion")], False, UTC_BASE + 11_000)
        before_own = len(decision_events(paths["db"]))
        advance(paths, UTC_BASE + 12_000, motion=True, lux=10)
        wait_until(lambda: lamp_on(paths), 15, "lamp re-owned by hallway rule")
        wait_until(
            lambda: len(decision_events(paths["db"])) > before_own and decision_events(paths["db"])[-1]["payload"].get("outcome") == "fired",
            15,
            "hallway re-own decision",
        )
        advance(paths, UTC_BASE + 13_000, motion=False)
        wait_until(
            lambda: (lambda rows: len(rows) == 1 and rows[0][3] == UTC_BASE + 13_000 + RELEASE_MS)(timer_rows(paths["db"])),
            15,
            "armed release timer at new UTC deadline",
        )
        writes_before_release = sim_writes(paths)
        before_release_events = len(decision_events(paths["db"]))
        advance(paths, UTC_BASE + 13_000 + RELEASE_MS)
        wait_until(lambda: not lamp_on(paths), 15, "release turns lamp off after 120 s")
        wait_until(lambda: len(timer_rows(paths["db"])) == 0, 15, "release timer removed after firing")
        release_decision = wait_until(
            lambda: (lambda evs: evs[-1] if len(evs) > before_release_events and evs[-1]["payload"].get("kind") == "release" else None)(decision_events(paths["db"])),
            15,
            "stored release decision",
        )
        check(release_decision["payload"].get("outcome") == "fired",
              "release decision stored as fired", str(release_decision["payload"]))
        check(release_decision["payload"]["actions"][0].get("value") is False and
              release_decision["payload"]["actions"][0].get("command_status") == "confirmed",
              "release action records lamp off and confirmed command", str(release_decision["payload"]))
        check(sim_writes(paths) > writes_before_release,
              "release action performs one confirmed physical write")

        # ------------------------------------------------------------------
        # 5. Human manual command cancels ownership and pending release.
        # ------------------------------------------------------------------
        advance(paths, UTC_BASE + 134_000, motion=True, lux=10)
        wait_until(lambda: lamp_on(paths), 15, "lamp re-owned before manual intervention")
        advance(paths, UTC_BASE + 135_000, motion=False)
        wait_until(
            lambda: (lambda rows: len(rows) == 1 and rows[0][3] == UTC_BASE + 135_000 + RELEASE_MS)(timer_rows(paths["db"])),
            15,
            "release timer armed before manual command",
        )
        snapshot = rpc.snapshot()
        lamp_obs = observations_by_target(snapshot)[lamp_power_target]
        check(lamp_obs["value"] is True and lamp_obs["quality"] == "confirmed",
              "lamp observation fresh before human command", str(lamp_obs))
        result = send_command(
            rpc,
            "req-human-lamp-off",
            lamp_power_target,
            False,
            snapshot["epoch"],
            lamp_obs["revision"],
            "stage3-human-lamp-off",
        )
        check(result.get("status") == "confirmed", "human IPC command confirmed by readback", str(result))
        wait_until(lambda: not lamp_on(paths), 15, "human command turns lamp off")
        wait_until(lambda: len(timer_rows(paths["db"])) == 0, 15, "manual intervention cancels pending release timer")
        wait_history_processed(paths, UTC_BASE + 135_000)
        release_fired_before = sum(
            1 for ev in decision_events(paths["db"])
            if ev["payload"].get("kind") == "release" and ev["payload"].get("outcome") == "fired"
        )
        advance(paths, UTC_BASE + 135_000 + RELEASE_MS)
        wait_history_processed(paths, UTC_BASE + 135_000 + RELEASE_MS)
        check(not lamp_on(paths), "lamp stays off after original release deadline")
        check(len(timer_rows(paths["db"])) == 0, "no release timer revived after manual intervention")
        release_fired_after = sum(
            1 for ev in decision_events(paths["db"])
            if ev["payload"].get("kind") == "release" and ev["payload"].get("outcome") == "fired"
        )
        check(release_fired_after == release_fired_before,
              "manual intervention prevents rule release from firing", f"{release_fired_before} -> {release_fired_after}")

        # ------------------------------------------------------------------
        # 6. Stale and unavailable occupancy never count as absence.
        # ------------------------------------------------------------------
        advance(paths, UTC_BASE + 271_000, motion=True, lux=10)
        wait_until(lambda: lamp_on(paths), 15, "lamp on before stale occupancy test")
        advance(paths, UTC_BASE + 272_000, motion=False)
        wait_until(
            lambda: (lambda rows: len(rows) == 1 and rows[0][3] == UTC_BASE + 272_000 + RELEASE_MS)(timer_rows(paths["db"])),
            15,
            "release timer armed for stale occupancy test",
        )
        release_before_stale = sum(
            1 for ev in decision_events(paths["db"])
            if ev["payload"].get("kind") == "release" and ev["payload"].get("outcome") == "fired"
        )
        write_clock(paths, UTC_BASE + 273_000)
        write_stimulus(paths, 1, [{"capability": "motion-1", "kind": "motion", "quality": "stale"}])
        wait_until(lambda: len(timer_rows(paths["db"])) == 0, 15, "stale occupancy cancels release timer")
        wait_history_processed(paths, UTC_BASE + 273_000)
        check(lamp_on(paths), "stale occupancy does not fire release or turn lamp off")
        check(sum(
            1 for ev in decision_events(paths["db"])
            if ev["payload"].get("kind") == "release" and ev["payload"].get("outcome") == "fired"
        ) == release_before_stale, "stale occupancy produces no release action")

        advance(paths, UTC_BASE + 274_000, motion=True, lux=10)
        wait_until(lambda: lamp_on(paths), 15, "lamp on before unavailable occupancy test")
        wait_until(
            lambda: any(ev["utc_ms"] >= UTC_BASE + 274_000 and ev["payload"].get("outcome") == "fired" for ev in decision_events(paths["db"])),
            15,
            "hallway edge decision before unavailable test",
        )
        advance(paths, UTC_BASE + 275_000, motion=False)
        wait_until(
            lambda: (lambda rows: len(rows) == 1 and rows[0][3] == UTC_BASE + 275_000 + RELEASE_MS)(timer_rows(paths["db"])),
            15,
            "release timer armed for unavailable occupancy test",
        )
        write_clock(paths, UTC_BASE + 276_000)
        write_stimulus(paths, 2, [{"capability": "motion-1", "kind": "motion", "quality": "unavailable"}])
        wait_until(lambda: len(timer_rows(paths["db"])) == 0, 15, "unavailable occupancy cancels release timer")
        wait_history_processed(paths, UTC_BASE + 276_000)
        check(lamp_on(paths), "unavailable occupancy does not fire release or turn lamp off")

        # ------------------------------------------------------------------
        # 7. Power loss mid-release: missed physical action is skipped.
        # ------------------------------------------------------------------
        advance(paths, UTC_BASE + 277_000, motion=True, lux=10)
        wait_until(
            lambda: any(ev["utc_ms"] >= UTC_BASE + 277_000 and ev["payload"].get("outcome") == "fired" for ev in decision_events(paths["db"])),
            15,
            "hallway edge decision before power loss",
        )
        advance(paths, UTC_BASE + 278_000, motion=False)
        wait_until(
            lambda: (lambda rows: len(rows) == 1 and rows[0][3] == UTC_BASE + 278_000 + RELEASE_MS)(timer_rows(paths["db"])),
            15,
            "release timer armed before power loss",
        )
        writes_before_kill = sim_writes(paths)
        check(lamp_on(paths), "lamp on with pending release before power loss")
        conn.close()
        stop_homed(process, log_handle, kill=True)
        processes.remove((process, log_handle))
        write_clock(paths, UTC_BASE + 278_000 + RELEASE_MS + 22_000)
        write_stimulus(paths, 3, [])
        process, log_handle = start_homed(paths)
        processes.append((process, log_handle))
        conn = connect_ipc(process, paths["sock"], paths["log"])
        rpc = Rpc(conn)
        snapshot = wait_snapshot_ready(rpc, paths)
        wait_until(lambda: len(timer_rows(paths["db"])) == 0, 15, "missed release timer cleared after restart")
        skip_decision = wait_until(
            lambda: next((ev for ev in decision_events(paths["db"])
                          if ev["payload"].get("outcome") == "skipped_missed" and ev["payload"].get("rule") == "hallway"), None),
            15,
            "stored skipped_missed decision after restart",
        )
        check(skip_decision["payload"].get("kind") == "release",
              "skipped missed decision identifies release timer", str(skip_decision["payload"]))
        check(lamp_on(paths), "missed physical release action is skipped after restart")
        check(sim_writes(paths) == writes_before_kill,
              "power-loss restart performs zero release writes", f"{writes_before_kill} -> {sim_writes(paths)}")
        check(db_scalar(paths["db"], "SELECT count(*) FROM rules WHERE id = 'hallway' AND tombstoned = 0;") == 1,
              "rules reload from SQLite after power loss")
        restored_obs = observations_by_target(snapshot).get(lamp_power_target)
        check(restored_obs is not None and restored_obs["value"] is True and restored_obs["quality"] == "confirmed",
              "snapshot restores confirmed lamp state after restart", str(restored_obs))

        # ------------------------------------------------------------------
        # 8. History summary/purge smoke and archive preservation.
        # ------------------------------------------------------------------
        discovery = rpc.discovery_candidates("req-history-before")
        history_before = discovery.get("history")
        check(isinstance(history_before, dict) and history_before.get("enabled") is True,
              "discovery response exposes history stats", str(history_before))
        check(history_before.get("summary_rebuilds", 0) > 0 and history_before.get("hourly_summaries", 0) > 0,
              "history summary maintenance built hourly summaries", str(history_before))
        check(history_before.get("raw_rows", 0) > 0 and history_before.get("semantic_events", 0) > 0,
              "samples and semantic events are persisted before purge", str(history_before))
        check(db_scalar(paths["db"], "SELECT count(*) FROM samples;") > 0, "raw samples persisted in SQLite")
        check(db_scalar(paths["db"], "SELECT count(*) FROM events;") > 0, "rule decisions persisted in events table")

        decision_count_before_far = len(decision_events(paths["db"]))
        conn.close()
        stop_homed(process, log_handle)
        processes.remove((process, log_handle))
        install_archive_rows(paths["db"])

        # Advance forty days and restart so maintenance runs with the new time.
        forty_days_ms = 40 * 24 * 60 * 60 * 1000
        far_utc = UTC_BASE + forty_days_ms
        write_clock(paths, far_utc)
        process, log_handle = start_homed(paths)
        processes.append((process, log_handle))
        conn = connect_ipc(process, paths["sock"], paths["log"])
        rpc = Rpc(conn)
        wait_snapshot_ready(rpc, paths)
        advance(paths, far_utc + 1_000)
        wait_until(
            lambda: (db_scalar(paths["db"], "SELECT purged_raw_rows FROM history_counters WHERE id = 1;") or 0) >= 1 and
                    (db_scalar(paths["db"], "SELECT last_purge_utc_ms FROM history_counters WHERE id = 1;") or 0) >= far_utc + 1_000,
            15,
            "history purge runs after advancing 40 days",
        )
        wait_until(lambda: last_history_built(paths) >= far_utc + 1_000, 15, "history summary build at far time")
        check(db_scalar(paths["db"], "SELECT count(*) FROM samples WHERE observed_utc_ms < ?;", (far_utc - 30 * 24 * 60 * 60 * 1000,)) == 0,
              "expired raw telemetry older than 30 days is purged")
        check(db_scalar(paths["db"], "SELECT count(*) FROM history_summaries WHERE resolution = 'hourly';") > 0,
              "hourly summaries persist after purge")
        check(len(decision_events(paths["db"])) >= decision_count_before_far,
              "semantic rule decisions retained within 90-day retention",
              f"{decision_count_before_far} -> {len(decision_events(paths['db']))}")
        jobs, records, cursors = archive_counts(paths["db"])
        check(jobs == 1 and records == 1 and cursors == 1,
              "history purge preserves archive jobs, records and cursors", f"{jobs}/{records}/{cursors}")
        history_after = rpc.discovery_candidates("req-history-after").get("history")
        check(isinstance(history_after, dict) and history_after.get("purge_runs", 0) >= 1 and history_after.get("dirty_buckets", 1) == 0,
              "history stats expose purge runs and clean dirty buckets", str(history_after))
        conn.close()
        stop_homed(process, log_handle)
        processes.remove((process, log_handle))

        # ------------------------------------------------------------------
        # 9. Explain every resulting action from stored causes.
        # ------------------------------------------------------------------
        final_events = decision_events(paths["db"])
        check(len(final_events) >= 6, "multiple stored rule decisions remain for explanation", str(len(final_events)))
        explained = run_explain(paths["db"], "--rule", "hallway")
        check(explained.returncode == 0, "homed explain --rule hallway exits 0", explained.stderr[-1000:])
        text = explained.stdout
        for event in final_events:
            check(f"event={event['id']} " in text, f"explain includes stored event {event['id']}", text[-4000:])
            check("rule=hallway" in text, "explain identifies hallway rule")
        for needle in (
            "outcome=fired", "outcome=condition_false", "outcome=skipped_missed",
            "kind=edge", "kind=release", "action[0]", "cap=lamp-1",
            "value=true", "value=false", "command=", "command_status=",
            "correlation=", "cause_chain=", "trigger=motion-1",
            "conditions_met=true", "conditions_met=false",
        ):
            check(needle in text, f"explain output contains {needle}", text[-4000:])
        fired_action_commands = [
            action.get("command")
            for event in final_events
            for action in event["payload"].get("actions", [])
            if action.get("command")
        ]
        check(len(fired_action_commands) >= 2, "stored decisions reference action command ids")
        for command_hex in fired_action_commands:
            check(f"command={command_hex}" in text,
                  f"explain links resulting action command {command_hex}", text[-4000:])

        sample_event = next(
            event for event in reversed(final_events)
            if event["payload"].get("kind") == "release" and event["payload"].get("actions")
        )
        sample_corr = sample_event["correlation"]
        by_correlation = run_explain(paths["db"], "--correlation", sample_corr)
        check(by_correlation.returncode == 0, "homed explain --correlation exits 0", by_correlation.stderr[-1000:])
        corr_lines = [line for line in by_correlation.stdout.splitlines() if line.strip()]
        check(corr_lines and all(f"correlation={sample_corr}" in line for line in corr_lines),
              "explain --correlation filters stored causes", by_correlation.stdout[-2000:])
        check(any(line.startswith(f"event={sample_event['id']} ") for line in corr_lines),
              "explain --correlation includes linked event", by_correlation.stdout[-2000:])
        by_event = run_explain(paths["db"], "--event", str(sample_event["id"]))
        check(by_event.returncode == 0, "homed explain --event exits 0", by_event.stderr[-1000:])
        event_lines = [line for line in by_event.stdout.splitlines() if line.strip()]
        check(event_lines and all(line.startswith(f"event={sample_event['id']} ") for line in event_lines),
              "explain --event filters to one stored event", by_event.stdout[-2000:])
        check(any("action[0]" in line and "cap=lamp-1" in line for line in event_lines),
              "explain --event prints the stored resulting action", by_event.stdout[-2000:])

        # ------------------------------------------------------------------
        # 10. Override CRUD persistence suppresses rule actions across restart.
        # ------------------------------------------------------------------
        override_base = tmpdir / "override"
        override_paths = prepare_instance(override_base, overrides=[{
            "id": "manual-ov",
            "capability": "lamp-1",
            "owner": "local-owner",
            "expires_utc_ms": None,
        }])
        process, log_handle = start_homed(override_paths)
        processes.append((process, log_handle))
        conn = connect_ipc(process, override_paths["sock"], override_paths["log"])
        rpc = Rpc(conn)
        wait_snapshot_ready(rpc, override_paths)
        check(db_scalar(override_paths["db"], "SELECT count(*) FROM overrides WHERE id = 'manual-ov';") == 1,
              "override persists in SQLite")
        advance(override_paths, UTC_BASE + 5_000, motion=True, lux=10)
        suppressed = wait_until(
            lambda: next((ev for ev in decision_events(override_paths["db"])
                          if ev["payload"].get("outcome") == "fired" and ev["payload"].get("actions")), None),
            15,
            "override-suppressed hallway decision",
        )
        action = suppressed["payload"]["actions"][0]
        check(action.get("status") == "skipped_override" and action.get("policy_reason") == "manual_override",
              "override suppresses rule action with explicit reason", str(action))
        check(not lamp_on(override_paths) and sim_writes(override_paths) == 0,
              "override suppression performs zero physical writes")
        conn.close()
        stop_homed(process, log_handle)
        processes.remove((process, log_handle))

        process, log_handle = start_homed(override_paths)
        processes.append((process, log_handle))
        conn = connect_ipc(process, override_paths["sock"], override_paths["log"])
        rpc = Rpc(conn)
        snapshot = wait_snapshot_ready(rpc, override_paths)
        check(db_scalar(override_paths["db"], "SELECT count(*) FROM overrides WHERE id = 'manual-ov';") == 1,
              "persisted override reloads across restart")
        before_override_restart = len(decision_events(override_paths["db"]))
        override_caps = db_cap_map(override_paths["db"])
        advance(override_paths, UTC_BASE + 6_000, motion=False)
        wait_latest_bool(override_paths, override_caps[("motion-1", "motion")], False, UTC_BASE + 6_000)
        advance(override_paths, UTC_BASE + 7_000, motion=True, lux=10)
        suppressed_again = wait_until(
            lambda: (lambda evs: evs[-1] if len(evs) > before_override_restart and evs[-1]["payload"].get("actions") else None)(decision_events(override_paths["db"])),
            15,
            "override suppression after restart",
        )
        check(suppressed_again["payload"]["actions"][0].get("status") == "skipped_override",
              "reloaded override still suppresses rule action", str(suppressed_again["payload"]))
        check(not lamp_on(override_paths) and sim_writes(override_paths) == 0,
              "reloaded override suppression performs zero physical writes")
        conn.close()
        stop_homed(process, log_handle)
        processes.remove((process, log_handle))

        override_explain = run_explain(override_paths["db"], "--rule", "hallway")
        check(override_explain.returncode == 0, "homed explain on override database exits 0", override_explain.stderr[-1000:])
        check("action_status=skipped_override" in override_explain.stdout and "policy_reason=manual_override" in override_explain.stdout,
              "explain reports override-suppressed rule actions", override_explain.stdout[-2000:])

        print("[PASS] Stage 3 exit test completed", flush=True)
        return 0
    except ExitTestFailure:
        if tmpdir is not None:
            for log_path in tmpdir.rglob("homed.log"):
                try:
                    text = log_path.read_text(encoding="utf-8", errors="replace")
                    print(f"[DEBUG] {log_path} tail:\n{text[-1500:]}", flush=True)
                except OSError:
                    pass
            for base in tmpdir.iterdir():
                try:
                    print(f"[DEBUG] base {base.name} clock={read_json(base / 'sim-clock.json')} state={read_json(base / 'sim-state.json')}", flush=True)
                    db_path = base / "home.db"
                    if db_path.exists():
                        evs = decision_events(db_path)
                        print(f"[DEBUG] last decisions: {json.dumps(evs[-4:], default=str)[:3000]}", flush=True)
                        print(f"[DEBUG] timers: {timer_rows(db_path)}", flush=True)
                except Exception as exc:
                    print(f"[DEBUG] base inspect failed: {exc}", flush=True)
        return 1
    except Exception as exc:
        print(f"[FAIL] unexpected error: {exc}", flush=True)
        import traceback
        traceback.print_exc()
        return 1
    finally:
        for proc, log_handle in processes:
            try:
                stop_homed(proc, log_handle, kill=True)
            except Exception:
                pass
        if tmpdir is not None:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

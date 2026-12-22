#!/usr/bin/env python3
"""Stage 6 exit test for homed (cold export and local inference).

Runs the built binary against a loopback fake Hub, simulated devices and an
offline model. Checks partial-upload recovery and readback, local retention,
the JSONL dataset projection, opt-in operations export and local control with
both dependencies disconnected. No real HF service or native NPU is tested.

Standard library only; deterministic; offline. Temporary directories are
removed in a finally block.
"""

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
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from harness_db import open_readonly

REPO = Path(__file__).resolve().parent.parent
HOMED = REPO / "zig-out" / "bin" / "homed"

UTC_BASE = 1_700_000_000_000  # 2023-11-14T22:13:20Z
MONO_BASE = 1_000
DAY_MS = 86_400_000
TEN_YEARS_MS = 10 * 365 * DAY_MS
BRIDGE_ID = "001788fffe123456"
BUCKET = "home-private"
TOKEN_ONE = "stage6-token-one"
TOKEN_TWO = "stage6-token-two"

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


# ---------------------------------------------------------------------------
# Loopback fake Hub/Xet server (archive HubClient HTTP protocol).

class FakeHubState:
    def __init__(self):
        self.lock = threading.Lock()
        self.objects = {}          # (bucket, path) -> bytes
        self.uploads = {}          # upload_id -> received data and eventual committed path
        self.staging = {}          # staging_id -> validated upload
        self.commit_order = []     # committed paths in order
        self.request_log = []      # (method, path, token)
        self.put_log = []          # (upload_id, offset, length, status, x-received-offset)
        self.readbacks = set()     # (bucket, path) served by a successful object GET
        self.upload_seq = 0
        self.put_count = 0
        self.delete_count = 0
        self.tokens_seen = []
        # fault injection
        self.fail_put_503 = 0
        self.interrupt_put = 0     # PUT number to interrupt (partial 503)
        self.interrupt_bytes = 0
        self.reject_token = None   # token to reject with 401
        self.reject_after_puts = 0
        self.omit_stat_sha = False

    def reset_faults(self):
        with self.lock:
            self.fail_put_503 = 0
            self.interrupt_put = 0
            self.interrupt_bytes = 0
            self.reject_token = None
            self.reject_after_puts = 0
            self.omit_stat_sha = False


class HubHandler(BaseHTTPRequestHandler):
    state = None  # set by the server

    def log_message(self, *args):
        pass

    def _record(self, method):
        token = ""
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[len("Bearer "):]
        parsed = urlparse(self.path)
        with self.state.lock:
            self.state.request_log.append((method, parsed.path, token))
            if token:
                self.state.tokens_seen.append(token)
        return parsed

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

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def do_POST(self):
        parsed = self._record("POST")
        path = parsed.path
        body = self._read_body()
        segs = [s for s in path.split("/") if s]
        st = self.state
        with st.lock:
            # /api/buckets/{bucket}/uploads
            if len(segs) == 4 and segs[:2] == ["api", "buckets"] and segs[3] == "uploads":
                st.upload_seq += 1
                upload_id = f"up-{st.upload_seq}"
                st.uploads[upload_id] = {"data": bytearray(), "path": None}
                self._send(200, json.dumps({"upload_id": upload_id}))
                return
            # /api/buckets/{bucket}/uploads/{id}/finish
            if len(segs) == 6 and segs[3] == "uploads" and segs[5] == "finish":
                upload_id = segs[4]
                up = st.uploads.get(upload_id)
                if up is None:
                    self._send(404, b"{}")
                    return
                payload = json.loads(body.decode("utf-8"))
                size = int(payload["size"])
                sha = payload["sha256"]
                if len(up["data"]) != size or hashlib.sha256(up["data"]).hexdigest() != sha:
                    self._send(409, b"{}")
                    return
                bucket = segs[2]
                staging_id = f"st-{sha[:16]}"
                st.staging[staging_id] = {"bucket": bucket, "upload_id": upload_id,
                                          "data": bytes(up["data"]), "sha": sha}
                self._send(200, json.dumps({"staging_id": staging_id}))
                return
            # /api/buckets/{bucket}/commit
            if len(segs) == 4 and segs[3] == "commit":
                payload = json.loads(body.decode("utf-8"))
                bucket = segs[2]
                obj_path = payload["path"]
                staging_id = payload["staging_id"]
                sha = payload["sha256"]
                staged = st.staging.get(staging_id)
                if staged is None or staged["bucket"] != bucket:
                    self._send(400, b"{}")
                    return
                if staged["sha"] != sha:
                    self._send(409, b"{}")
                    return
                existing = st.objects.get((bucket, obj_path))
                if existing is not None:
                    if hashlib.sha256(existing).hexdigest() != sha:
                        self._send(409, b"{}")  # digest conflict
                        return
                    self._send(200, b"{}")
                    return
                st.uploads[staged["upload_id"]]["path"] = obj_path
                st.objects[(bucket, obj_path)] = staged["data"]
                st.commit_order.append(obj_path)
                self._send(200, b"{}")
                return
        self._send(400, b"{}")

    def do_PUT(self):
        parsed = self._record("PUT")
        query = parse_qs(parsed.query)
        body = self._read_body()
        segs = [s for s in parsed.path.split("/") if s]
        if len(segs) != 5 or segs[:2] != ["api", "buckets"] or segs[3] != "uploads" or "offset" not in query:
            self._send(400, b"{}")
            return
        upload_id = segs[4]
        offset = int(query["offset"][0])
        st = self.state
        with st.lock:
            up = st.uploads.get(upload_id)
            if up is None or offset < 0 or offset > len(up["data"]):
                self._send(409, b"{}")
                return
            st.put_count += 1
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            headers = {}
            if st.reject_token and token == st.reject_token and st.put_count > st.reject_after_puts:
                status = 401
            elif st.put_count == st.interrupt_put:
                partial = body[:st.interrupt_bytes]
                end = offset + len(partial)
                up["data"][offset:end] = partial
                status = 503
                headers["x-received-offset"] = str(end)
            elif st.fail_put_503:
                st.fail_put_503 -= 1
                status = 503
            else:
                end = offset + len(body)
                up["data"][offset:end] = body
                status = 200
                headers["x-received-offset"] = str(end)
            self._send(status, b"{}", headers)
            st.put_log.append((upload_id, offset, len(body), status, headers.get("x-received-offset")))

    def do_DELETE(self):
        parsed = self._record("DELETE")
        segs = [s for s in parsed.path.split("/") if s]
        st = self.state
        with st.lock:
            if len(segs) >= 4 and segs[0] == "api" and segs[1] == "buckets" and segs[3] == "objects":
                st.delete_count += 1
                bucket = segs[2]
                obj_path = "/".join(segs[4:])
                st.objects.pop((bucket, obj_path), None)
                self._send(200, b"{}")
                return
        self._send(400, b"{}")

    def do_GET(self):
        parsed = self._record("GET")
        segs = [s for s in parsed.path.split("/") if s]
        st = self.state
        # PUT-style chunk upload is handled in do_PUT; GET covers stat/object.
        with st.lock:
            if len(segs) >= 4 and segs[0] == "api" and segs[1] == "buckets" and segs[3] == "objects":
                bucket = segs[2]
                tail = segs[4:]
                stat_mode = tail and tail[-1] == "stat"
                obj_path = "/".join(tail[:-1] if stat_mode else tail)
                key = (bucket, obj_path)
                data = st.objects.get(key)
                if data is None:
                    self._send(404, b"{}")
                    return
                if stat_mode:
                    out = {"size": len(data)}
                    if not st.omit_stat_sha:
                        out["sha256"] = hashlib.sha256(data).hexdigest()
                    self._send(200, json.dumps(out))
                    return
                self._send(200, data)
                st.readbacks.add(key)
                return
        self._send(400, b"{}")


def start_fake_hub():
    state = FakeHubState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), HubHandler)
    HubHandler.state = state
    server.state = state
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, state, port


# ---------------------------------------------------------------------------
# IPC helpers (same framing as the board IPC).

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


class LocalRpc:
    def __init__(self, conn):
        self.conn = conn
        self.snapshot_counter = 0

    def request(self, request_id, kind, body):
        send_frame(self.conn, {"v": 1, "kind": kind, "request_id": request_id, "body": body})
        return recv_frame(self.conn)

    def snapshot(self):
        self.snapshot_counter += 1
        request_id = f"req-snap-{self.snapshot_counter}"
        frame = self.request(request_id, "snapshot", {
            "snapshot_id": "snap-request", "part": 1, "final": True, "epoch": "request",
            "revision": "0", "areas": [], "devices": [], "descriptors": [], "observations": [],
        })
        if frame.get("kind") == "error":
            raise ExitTestFailure(f"snapshot error: {frame.get('body')}")
        return frame["body"]

    def command(self, command_id, target, value, epoch, revision, request_id):
        frame = self.request(request_id, "command", {
            "command_id": command_id, "target": target, "value": value,
            "expected_epoch": epoch, "expected_revision": str(revision),
        })
        if frame.get("kind") == "error":
            raise ExitTestFailure(f"command error: {frame.get('body')}")
        if frame.get("kind") != "result":
            raise ExitTestFailure(f"unexpected command response: {frame}")
        return frame["body"]


def connect_ipc(proc, sock_path, log_path, timeout=20.0):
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


def wait_until(predicate, timeout, label, interval=0.05, *, clock_path=None):
    deadline = time.monotonic() + timeout
    last_value = None
    clock = read_json(clock_path) if clock_path is not None else None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            last_value = value
            if value:
                return value
        except Exception as exc:  # pragma: no cover - diagnostic
            last_value = repr(exc)
        if clock is not None:
            # Drive maintenance and upload backoff without crossing a UTC
            # partition or changing receipt timestamps. Timeout stays real.
            clock["mono_ms"] += 250
            atomic_write_json(clock_path, clock)
        time.sleep(interval)
    raise ExitTestFailure(f"timed out waiting for {label}: last={last_value!r}")


# ---------------------------------------------------------------------------
# homed driving helpers.

def initial_sim_state(lamp_on=False, motion=False, motion_valid=True, lux=10):
    return {
        "version": 1,
        "writes": 0,
        "hue": {
            "bridge_name": "Stage6 Bridge",
            "lights": [{
                "id": "lamp-1", "device_id": "dev-lamp-1", "name": "Hall lamp",
                "on": lamp_on, "brightness": 50, "mirek": 350, "xy": [0.4573, 0.41],
            }],
            "sensors": [
                {"kind": "motion", "id": "motion-1", "device_id": "dev-motion-1",
                 "name": "Hall motion", "motion": motion, "motion_valid": motion_valid},
                {"kind": "light_level", "id": "lux-1", "device_id": "dev-motion-1",
                 "name": "Hall lux", "light_level": lux},
            ],
        },
    }


def write_clock(paths, utc_ms):
    previous = read_json(paths["clock"])
    mono_ms = previous["mono_ms"] + (utc_ms - previous["utc_ms"])
    atomic_write_json(paths["clock"], {"mono_ms": mono_ms, "utc_ms": utc_ms})


def mutate_state(paths, lamp=None, motion=None, motion_valid=None, lux=None):
    state = read_json(paths["state"])
    for light in state["hue"]["lights"]:
        if light["id"] == "lamp-1" and lamp is not None:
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


def advance(paths, utc_ms, lamp=None, motion=None, motion_valid=None, lux=None):
    write_clock(paths, utc_ms)
    if any(value is not None for value in (lamp, motion, motion_valid, lux)):
        mutate_state(paths, lamp=lamp, motion=motion, motion_valid=motion_valid, lux=lux)


def db_scalar(path, sql, params=()):
    conn = open_readonly(path)
    try:
        return conn.execute(sql, params).fetchone()[0]
    finally:
        conn.close()


def prepare_instance(base):
    base.mkdir(parents=True, exist_ok=True)
    config = [{
        "integration": "hue", "external_id": BRIDGE_ID,
        "endpoint": "192.0.2.10", "port": 443,
        "secret_scope": "hue", "secret_key": "clip_v2",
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
        "projection": base / "projection",
        "sock": base / "run" / "local.sock",
        "log": base / "homed.log",
    }
    atomic_write_json(paths["config"], config)
    atomic_write_json(paths["secrets"], {"hue:clip_v2": "stage6-fixture-credential"})
    atomic_write_json(paths["state"], initial_sim_state())
    atomic_write_json(paths["clock"], {"mono_ms": MONO_BASE, "utc_ms": UTC_BASE})
    atomic_write_json(paths["rules"], {"rules": [HALLWAY_RULE]})
    return paths


def start_homed(paths, hub_port, archive_extra=None, env_extra=None):
    sock_dir = paths["base"] / "run"
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("HOME_"):
            env.pop(key, None)
    env["HOME_ARCHIVE_TOKEN"] = TOKEN_ONE
    env["HOME_ARCHIVE_TOKEN_NEXT"] = TOKEN_TWO
    if env_extra:
        env.update(env_extra)
    log_handle = open(paths["log"], "ab")
    command = [
        str(HOMED),
        "--socket-dir", str(sock_dir),
        "--db", str(paths["db"]),
        "--config", str(paths["config"]),
        "--secrets", str(paths["secrets"]),
        "--simulator-state", str(paths["state"]),
        "--sim-clock", str(paths["clock"]),
        "--rules", str(paths["rules"]),
        "--refresh-ms", "200",
        "--reconcile-ms", "600000",
        "--history-summary-ms", "1000",
        "--history-purge-ms", "1000",
        "--archive-spool-dir", str(paths["spool"]),
        "--archive-projection-dir", str(paths["projection"]),
        "--archive-seal-ms", "200",
        "--archive-upload-ms", "200",
    ]
    if hub_port is not None:
        command += [
            "--archive-bucket", BUCKET,
            "--archive-sim-endpoint", f"127.0.0.1:{hub_port}",
            "--archive-token-ref", "HOME_ARCHIVE_TOKEN",
        ]
    if archive_extra:
        command += archive_extra
    proc = subprocess.Popen(command, cwd=str(REPO), env=env, stdout=log_handle, stderr=subprocess.STDOUT)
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


def wait_snapshot_ready(rpc, timeout=20.0):
    def ready():
        snapshot = rpc.snapshot()
        targets = set(item["target"] for item in snapshot["observations"])
        # At least one observation must be present for the archive to have data.
        if targets:
            return snapshot
        return None
    return wait_until(ready, timeout, "snapshot observations")


def cap_id_hex(paths, endpoint):
    conn = open_readonly(paths["db"])
    try:
        row = conn.execute(
            "SELECT c.id FROM capabilities c "
            "JOIN devices d ON c.device_id = d.id "
            "JOIN instances i ON d.instance_id = i.id "
            "WHERE c.endpoint = ? LIMIT 1;",
            (endpoint,),
        ).fetchone()
        return row[0].hex() if row else None
    finally:
        conn.close()


def wait_archive_job(paths, status, timeout=20.0):
    def found():
        return db_scalar(
            paths["db"],
            "SELECT count(*) FROM archive_jobs WHERE status = ?;",
            (status,),
        ) >= 1
    return wait_until(found, timeout, f"archive job with status {status}", clock_path=paths["clock"])


def wait_spool_file(paths, timeout=20.0):
    def found():
        try:
            files = list(paths["spool"].glob("*.jsonl"))
            return files if files else None
        except OSError:
            return None
    return wait_until(found, timeout, "spool sealed file", clock_path=paths["clock"])


def run_homed_cli(args, env_extra=None, timeout=30):
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("HOME_"):
            env.pop(key, None)
    env["HOME_ARCHIVE_TOKEN"] = TOKEN_ONE
    env["HOME_ARCHIVE_TOKEN_NEXT"] = TOKEN_TWO
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [str(HOMED), *args],
        cwd=str(REPO), env=env, text=True, capture_output=True, timeout=timeout,
    )


def archive_rows(path):
    db = open_readonly(path)
    try:
        jobs = set(db.execute("SELECT id, status, sha256_hex FROM archive_jobs"))
        records = set(db.execute("SELECT commit_seq, stream, kind FROM archive_records"))
        return jobs, records
    finally:
        db.close()


def check_publication(paths, hub):
    db = open_readonly(paths["db"])
    try:
        jobs = db.execute(
            "SELECT stream, day_utc, part, sha256_hex, spool_path, status FROM archive_jobs"
        ).fetchall()
    finally:
        db.close()
    check(jobs and all(job[-1] == "verified" for job in jobs), "every sealed job has been verified")
    prefixes = {"semantic_events": "events", "numeric_telemetry": "telemetry"}
    expected = {}
    for stream, day, part, digest, spool_path, _ in jobs:
        path = f"{prefixes[stream]}/{day.replace('-', '/')}/part-{part:04d}-{digest}.jsonl"
        data = Path(spool_path).read_bytes()
        check(data and hashlib.sha256(data).hexdigest() == digest, "sealed part matches its outbox digest", path)
        expected[path] = data

    with hub.lock:
        commits = hub.commit_order
        check(commits and "manifest-" in commits[-1], "manifest committed last", str(commits))
        check(all(p.startswith(("events/", "telemetry/")) for p in commits),
              "only enabled streams published to immutable paths", str(commits))
        check({p for p in commits if "manifest-" not in p} == expected.keys(),
              "committed paths match all sealed jobs", str(commits))
        check(any(status == 401 for _, _, _, status, _ in hub.put_log) and TOKEN_TWO in hub.tokens_seen,
              "401 token renewal observed")
        interrupted = next((i for i, (_, _, _, status, header) in enumerate(hub.put_log)
                            if status == 503 and header is not None), None)
        check(interrupted is not None, "interrupted PUT returned 503 with x-received-offset")
        upload_id, start, size, _, header = hub.put_log[interrupted]
        received = int(header)
        check(start < received == start + hub.interrupt_bytes < start + size,
              "503 acknowledges only a prefix of the chunk", str(hub.put_log))
        retry = next((entry for entry in hub.put_log[interrupted + 1:] if entry[0] == upload_id), None)
        check(retry and retry[1:4] == (received, start + size - received, 200),
              "retry sends only the remaining suffix at the advertised offset", str(hub.put_log))
        check(hub.uploads[upload_id]["path"] in expected, "interrupted upload committed to its spool path")
        for path, data in expected.items():
            key = (BUCKET, path)
            check(key in hub.readbacks and hub.objects.get(key) == data,
                  "successful object GET and byte-identical spool readback", path)


def main():
    if not HOMED.exists():
        print(f"[FAIL] missing homed binary at {HOMED}; run zig build first", flush=True)
        return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="home-stage6-"))
    processes = []
    log_handles = []
    connections = []
    hub_servers = []
    try:
        # ---- Phase 1: default remote export OFF (no bucket configured) ----
        base_off = prepare_instance(tmpdir / "phase-off")
        proc_off, log_off = start_homed(base_off, hub_port=None)
        processes.append(proc_off)
        log_handles.append(log_off)
        conn_off = connect_ipc(proc_off, base_off["sock"], base_off["log"])
        connections.append(conn_off)
        rpc_off = LocalRpc(conn_off)
        wait_snapshot_ready(rpc_off)
        # Drive the hallway rule to create a decision + samples.
        advance(base_off, UTC_BASE + 1000, motion=True, lux=10)
        wait_until(lambda: db_scalar(base_off["db"],
                   "SELECT count(*) FROM events WHERE kind = 'rule_decision';") >= 1,
                   20, "rule decision event (export off)", clock_path=base_off["clock"])
        # Advance past the day boundary so the completed day seals locally.
        advance(base_off, UTC_BASE + DAY_MS + 2000)
        wait_spool_file(base_off)
        wait_archive_job(base_off, "sealed")
        job_count = db_scalar(base_off["db"], "SELECT count(*) FROM archive_jobs;")
        check(job_count >= 1, "local sealing happens with remote export OFF", f"jobs={job_count}")
        code_off = stop_homed(proc_off, log_off, conn_off)
        check(code_off == 0, "homed exits cleanly in export-off phase", f"code={code_off}")

        # ---- Phase 2: full archive round trip against the fake Hub ----
        hub_server, hub_state, hub_port = start_fake_hub()
        hub_servers.append(hub_server)
        base = prepare_instance(tmpdir / "phase-on")
        # First reject the token, then fail before accepting any bytes. On the
        # third PUT accept a prefix and require the client to resume that upload.
        hub_state.fail_put_503 = 1
        hub_state.interrupt_put = 3
        hub_state.interrupt_bytes = 17
        hub_state.reject_token = TOKEN_ONE
        hub_state.reject_after_puts = 0
        hub_state.omit_stat_sha = True  # force readback verification
        proc, log_handle = start_homed(base, hub_port)
        processes.append(proc)
        log_handles.append(log_handle)
        conn = connect_ipc(proc, base["sock"], base["log"])
        connections.append(conn)
        rpc = LocalRpc(conn)
        wait_snapshot_ready(rpc)
        # Drive motion true + low lux -> hallway rule fires -> lamp on.
        advance(base, UTC_BASE + 1000, motion=True, lux=10)
        wait_until(lambda: db_scalar(base["db"],
                   "SELECT count(*) FROM events WHERE kind = 'rule_decision';") >= 1,
                   20, "hallway rule decision", clock_path=base["clock"])
        # Seal the completed day.
        advance(base, UTC_BASE + DAY_MS + 2000)
        spool_files = wait_spool_file(base)
        check(len(spool_files) >= 1, "daily UTC part sealed into the local spool", f"{spool_files}")
        wait_archive_job(base, "verified", timeout=30)
        # Wait until every sealed job has been published so the final stream's
        # manifest is guaranteed to be the last commit, not a mid-publish read.
        wait_until(lambda: db_scalar(base["db"],
                   "SELECT count(*) FROM archive_jobs WHERE status = 'sealed';") == 0,
                   30, "all archive jobs published", clock_path=base["clock"])

        check_publication(base, hub_state)

        # ---- Phase 3: ten-year purge with the original Hub still serving ----
        jobs_before, records_before = archive_rows(base["db"])
        check(jobs_before and records_before, "archive jobs and records exist before purge")
        decision = db_scalar(base["db"], "SELECT id FROM events WHERE kind = 'rule_decision' LIMIT 1")
        purge_time = UTC_BASE + DAY_MS + 2000 + TEN_YEARS_MS
        advance(base, purge_time)
        wait_until(lambda: db_scalar(base["db"],
                   "SELECT last_purge_utc_ms FROM history_counters WHERE id = 1") >= purge_time
                   and db_scalar(base["db"], "SELECT count(*) FROM events WHERE id = ?", (decision,)) == 0,
                   30, "ten-year purge", clock_path=base["clock"])
        code = stop_homed(proc, log_handle, conn)
        check(code == 0, "homed exits cleanly in archive phase", f"code={code}")
        check(db_scalar(base["db"], "SELECT count(*) FROM events WHERE id = ?", (decision,)) == 0,
              "ten-year purge removed the old local rule decision")
        # The clock jump may also seal new data. No pre-existing job or record
        # may be lost, even if a new row would keep the total count unchanged.
        jobs_after, records_after = archive_rows(base["db"])
        check(jobs_before <= jobs_after and records_before <= records_after,
              "archive jobs and records survive the purge",
              f"jobs={len(jobs_before)}->{len(jobs_after)} records={len(records_before)}->{len(records_after)}")

        # The explicit owner CLI must also refuse a delete without confirmation,
        # not merely fail because the endpoint is unreachable.
        no_confirm = run_homed_cli([
            "archive", "delete", "--path", hub_state.commit_order[0], "--bucket", BUCKET,
            "--sim-endpoint", f"127.0.0.1:{hub_port}",
        ])
        check(no_confirm.returncode != 0, "owner delete requires confirmation", no_confirm.stderr[-300:])
        with hub_state.lock:
            check(hub_state.delete_count == 0 and not any(method == "DELETE"
                  for method, _, _ in hub_state.request_log), "zero remote DELETE requests during retention")
            check(all((BUCKET, path) in hub_state.objects for path in hub_state.commit_order),
                  "published objects remain on the live Hub")

        # ---- Phase 4: private Dataset projection ----
        hub_state.reset_faults()
        with hub_state.lock:
            hub_state.commit_order.clear()

        # A fresh instance with dataset + ops enabled.
        base_ds = prepare_instance(tmpdir / "phase-dataset")
        proc_ds, log_ds = start_homed(base_ds, hub_port, archive_extra=[
            "--archive-dataset-repo", "owner/home-semantic",
            "--archive-dataset-config", "semantic-v1",
            "--archive-dataset-stream", "semantic_events",
            "--archive-sim-dataset-eligible",
            "--archive-ops-dataset",
            "--archive-ops-repo", "owner/home-ops",
            "--archive-ops-sampled",
            "--archive-ops-salt", "11" * 16,
        ])
        processes.append(proc_ds)
        log_handles.append(log_ds)
        conn_ds = connect_ipc(proc_ds, base_ds["sock"], base_ds["log"])
        connections.append(conn_ds)
        rpc_ds = LocalRpc(conn_ds)
        wait_snapshot_ready(rpc_ds)
        advance(base_ds, UTC_BASE + 1000, motion=True, lux=10)
        wait_until(lambda: db_scalar(base_ds["db"],
                   "SELECT count(*) FROM events WHERE kind = 'rule_decision';") >= 1,
                   20, "dataset phase rule decision", clock_path=base_ds["clock"])
        advance(base_ds, UTC_BASE + DAY_MS + 2000)
        # Dataset projection writes an approved readable file from the local spool.
        wait_until(lambda: (base_ds["projection"] / "dataset_semantic_events_schema_v1.jsonl").exists(),
                   30, "dataset projection file", clock_path=base_ds["clock"])
        projection = (base_ds["projection"] / "dataset_semantic_events_schema_v1.jsonl").read_text()
        proj_lines = [ln for ln in projection.splitlines() if ln.strip()]
        check(len(proj_lines) >= 1, "dataset projection contains approved rows", f"{len(proj_lines)}")
        # Sensitive channels are excluded by default: no credential/occupancy raw text.
        blob = projection.lower()
        check("credential" not in blob and "secret" not in blob,
              "dataset projection excludes sensitive channels", projection[:200])
        expected_keys = {"schema_version", "event_id", "ts_utc_ms", "device_pseudonym",
                         "capability_pseudonym", "value", "unit", "quality", "source", "correlation"}
        expected_rows = db_scalar(base_ds["db"],
                                  "SELECT sum(row_count) FROM archive_jobs WHERE stream = 'semantic_events'")
        check(len(proj_lines) == expected_rows and all(
            isinstance(row, dict) and row.keys() == expected_keys and row["schema_version"] == 1
            for row in map(json.loads, proj_lines)
        ), "all sealed semantic rows projected with the exact 10-field schema")
        # An unrelated cold-stream receipt is not evidence of operations export.
        wait_until(lambda: db_scalar(base_ds["db"],
                   "SELECT count(*) FROM archive_jobs WHERE stream = 'operations' AND status = 'verified'") > 0,
                   30, "verified operations dataset job", clock_path=base_ds["clock"])

        # ---- Phase 5: AI offline explanation of the stored hallway decision ----
        event_id = db_scalar(base_ds["db"],
                             "SELECT id FROM events WHERE kind = 'rule_decision' ORDER BY id LIMIT 1;")
        check(event_id is not None, "stored rule decision event exists", str(event_id))
        # Cause id comes from the stored payload.
        payload = db_scalar(base_ds["db"],
                            "SELECT payload_redacted_json FROM events WHERE id = ?;", (event_id,))
        cause_id = json.loads(payload).get("cause_id")
        check(cause_id, "stored decision has a cause id", str(payload)[:200])

        explain = run_homed_cli([
            "ai", "explain", "--db", str(base_ds["db"]),
            "--event", str(event_id), "--ai-sim-fake",
        ])
        check(explain.returncode == 0, "ai explain succeeds offline", explain.stderr[-400:])
        explained = json.loads(explain.stdout)
        check(explained.get("simulated") is True, "explanation marked simulated", explain.stdout[:200])
        check(explained.get("native_npu_accepted") is False, "native NPU not accepted", explain.stdout[:200])
        check("hardware_gap" in explained and "VENTUNO Q" in explained.get("hardware_gap", ""),
              "native NPU reported as hardware gap", explained.get("hardware_gap", ""))
        claims = explained.get("claims", [])
        check(any(c.get("event_id") == event_id for c in claims),
              "explanation references the stored event id", str(claims))
        check(any(c.get("cause_id") == cause_id for c in claims),
              "explanation references the stored cause id", str(claims))

        # Malformed model output is rejected with a typed error.
        # (Use the loopback endpoint against a fake AI server returning garbage.)
        ai_server, ai_state, ai_port = start_fake_ai(malformed=True)
        hub_servers.append(ai_server)
        bad = run_homed_cli([
            "ai", "explain", "--db", str(base_ds["db"]),
            "--event", str(event_id), "--ai-endpoint", f"127.0.0.1:{ai_port}",
        ])
        check(bad.returncode != 0, "malformed AI output rejected", bad.stdout + bad.stderr)

        # Unknown-reference model output is rejected.
        ai_server2, ai_state2, ai_port2 = start_fake_ai(malformed=False, unknown_ref=True)
        hub_servers.append(ai_server2)
        unknown = run_homed_cli([
            "ai", "explain", "--db", str(base_ds["db"]),
            "--event", str(event_id), "--ai-endpoint", f"127.0.0.1:{ai_port2}",
        ])
        check(unknown.returncode != 0, "unknown-reference AI output rejected", unknown.stdout + unknown.stderr)

        # Model unavailable -> clean typed error, no crash.
        dead = run_homed_cli([
            "ai", "explain", "--db", str(base_ds["db"]),
            "--event", str(event_id), "--ai-endpoint", "127.0.0.1:1",
        ])
        check(dead.returncode != 0, "unavailable model returns typed error", dead.stderr[-300:])

        # ---- Phase 6: disconnect Hub + AI; local controls still work ----
        code_ds = stop_homed(proc_ds, log_ds, conn_ds)
        check(code_ds == 0, "homed exits cleanly in dataset phase", f"code={code_ds}")
        for server in hub_servers:
            server.shutdown()
            server.server_close()
        hub_servers.clear()
        # Restart homed with the Hub endpoint now dead; controls must continue.
        base_dc = prepare_instance(tmpdir / "phase-disconnect")
        proc_dc, log_dc = start_homed(base_dc, hub_port)  # port no longer served
        processes.append(proc_dc)
        log_handles.append(log_dc)
        conn_dc = connect_ipc(proc_dc, base_dc["sock"], base_dc["log"])
        connections.append(conn_dc)
        rpc_dc = LocalRpc(conn_dc)
        snap_dc = wait_snapshot_ready(rpc_dc)
        lamp_target = None
        for desc in snap_dc["descriptors"]:
            if desc["kind"] == "power":
                lamp_target = desc["target"]
                break
        check(lamp_target is not None, "snapshot exposes a controllable lamp", str(snap_dc)[:300])
        # A local motion-driven rule still operates with the Hub disconnected.
        advance(base_dc, UTC_BASE + 1000, motion=True, lux=10)
        wait_until(lambda: db_scalar(base_dc["db"],
                   "SELECT count(*) FROM events WHERE kind = 'rule_decision';") >= 1,
                   20, "rule still operates with Hub disconnected", clock_path=base_dc["clock"])
        # An explicit local IPC command still works.
        revision = db_scalar(base_dc["db"],
                             "SELECT revision FROM latest WHERE capability_id = ?;",
                             (bytes.fromhex(lamp_target),)) or 0
        result = rpc_dc.command(
            "018fd7e6-40b5-75a0-972d-44c2f78ccd78",
            lamp_target, True, snap_dc["epoch"], revision, "req-cmd-disc",
        )
        check(result.get("status") in ("accepted", "submitted", "confirmed", "assumed", "unknown"),
              "local command accepted with Hub disconnected", str(result))

        print("[PASS] Stage 6 exit test completed", flush=True)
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
        for server in hub_servers:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Fake AI server (OpenAI-style chat completions) for loopback explanation tests.

class AiHandler(BaseHTTPRequestHandler):
    mode = "ok"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/health":
            body = json.dumps({"status": "ok", "backend": "npu"}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(length)
        if self.mode == "malformed":
            body = b"not-json"
        elif self.mode == "unknown_ref":
            body = json.dumps({
                "choices": [{"message": {"content": json.dumps({
                    "summary": "ignored",
                    "claims": [{"claim": "trigger", "event_id": 999999, "cause_id": 888888}],
                })}}]
            }).encode()
        else:
            body = json.dumps({
                "choices": [{"message": {"content": json.dumps({
                    "summary": "Motion triggered the hallway rule.",
                    "claims": [{"claim": "trigger", "event_id": 1, "cause_id": 1}],
                })}}]
            }).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def start_fake_ai(malformed=False, unknown_ref=False):
    handler = type("AiHandlerCfg", (AiHandler,), {})
    handler.mode = "malformed" if malformed else ("unknown_ref" if unknown_ref else "ok")
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, None, server.server_address[1]


if __name__ == "__main__":
    sys.exit(main())
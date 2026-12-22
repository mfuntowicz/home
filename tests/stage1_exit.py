#!/usr/bin/env python3
"""Stage 1 exit test for homed.

Proves the section 12 Stage 1 exit criteria against the real built binary:
add a driver using only a new directory, rebuild, observe its device, change a
value, recover after a restart without duplicate effects, and fail compilation
on an invalid driver. Standard library only; deterministic; offline.
"""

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
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ZIG = Path.home() / ".zig" / "latest" / "zig"
HOMED = REPO / "zig-out" / "bin" / "homed"
INTEGRATIONS = REPO / "src" / "integrations"
STAGE_VALID = INTEGRATIONS / "stage1_probe"
STAGE_INVALID = INTEGRATIONS / "stage1_invalid"

VALID_DRIVER = '''const std = @import("std");
const h = @import("home");

pub const manifest: h.Manifest = .{
    .id = "stage1_probe",
    .name = "Stage 1 Probe Device",
    .config_version = 1,
    .link = .local_poll,
    .matches = &.{.{ .mdns = "_stage1_probe._tcp.local." }},
    .capabilities = &.{ .power, .brightness, .temperature, .battery },
};

const Parsed = struct {
    power: ?bool = null,
    brightness: ?i64 = null,
    temperature: ?i64 = null,
    battery: ?i64 = null,
};

fn parseStateBody(body: []const u8) error{InvalidResponse}!Parsed {
    var parsed = Parsed{};
    var it = std.mem.splitScalar(u8, body, '\\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.InvalidResponse;
        const name = line[0..eq];
        const value = line[eq + 1 ..];
        if (std.mem.eql(u8, name, "power")) {
            if (parsed.power != null) return error.InvalidResponse;
            if (std.mem.eql(u8, value, "1")) {
                parsed.power = true;
            } else if (std.mem.eql(u8, value, "0")) {
                parsed.power = false;
            } else return error.InvalidResponse;
        } else if (std.mem.eql(u8, name, "brightness")) {
            if (parsed.brightness != null) return error.InvalidResponse;
            parsed.brightness = std.fmt.parseInt(i64, value, 10) catch return error.InvalidResponse;
            h.validateValue(.brightness, .{ .integer = parsed.brightness.? }) catch return error.InvalidResponse;
        } else if (std.mem.eql(u8, name, "temperature")) {
            if (parsed.temperature != null) return error.InvalidResponse;
            parsed.temperature = std.fmt.parseInt(i64, value, 10) catch return error.InvalidResponse;
            h.validateValue(.temperature, .{ .integer = parsed.temperature.? }) catch return error.InvalidResponse;
        } else if (std.mem.eql(u8, name, "battery")) {
            if (parsed.battery != null) return error.InvalidResponse;
            parsed.battery = std.fmt.parseInt(i64, value, 10) catch return error.InvalidResponse;
            h.validateValue(.battery, .{ .integer = parsed.battery.? }) catch return error.InvalidResponse;
        } else return error.InvalidResponse;
    }
    return parsed;
}

const form_fields = [_]h.FormField{
    .{ .id = "host", .label = "Host", .kind = .host },
    .{ .id = "api_token", .label = "API token", .kind = .secret },
};

fn fieldsPresent(values: []const h.FieldValue) bool {
    for (values) |field| {
        if (std.mem.eql(u8, field.id, "host")) {
            switch (field.value) {
                .host => |text| if (text.len != 0) return true,
                else => {},
            }
        }
    }
    return false;
}

pub const Driver = struct {
    allocator: std.mem.Allocator,
    transport: h.Transport,
    clock: *const h.Clock,
    cancellation: *h.Cancellation,
    external_id: []const u8,
    deinitialized: bool = false,

    fn key(self: *Driver, kind: h.Kind) h.Key {
        return .{ .external_device = self.external_id, .endpoint = "main", .kind = kind };
    }

    pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
        return switch (input) {
            .cancel => .{ .failure = .{ .token = flow.nextToken(), .message = "Setup cancelled", .recoverable = false } },
            .start => .{ .physical_button = .{ .token = flow.nextToken(), .instruction = "Press the button on the probe device." } },
            .confirmation => .{ .form = .{ .token = flow.nextToken(), .title = "Probe setup", .description = "Enter connection details.", .fields = &form_fields } },
            .retry => .{ .form = .{ .token = flow.nextToken(), .title = "Probe setup", .description = "Enter connection details.", .fields = &form_fields } },
            .fields => |fields| if (fieldsPresent(fields.values))
                .{ .completion = .{ .token = flow.nextToken() } }
            else
                .{ .failure = .{ .token = flow.nextToken(), .message = "Host is required.", .recoverable = true } },
        };
    }

    pub fn init(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Driver {
        if (config.config_version != manifest.config_version) return error.InvalidConfig;
        if (config.external_id.len == 0 or config.endpoint.len == 0) return error.InvalidConfig;
        const secret_ref = config.secret orelse return error.InvalidConfig;
        _ = try ctx.secret(secret_ref);
        const external_id = try ctx.allocator.dupe(u8, config.external_id);
        return .{
            .allocator = ctx.allocator,
            .transport = ctx.transport,
            .clock = ctx.clock,
            .cancellation = ctx.cancellation,
            .external_id = external_id,
        };
    }

    pub fn enumerate(self: *Driver, sink: *h.Inventory) h.DriverError!void {
        try self.cancellation.check();
        try sink.device(self.external_id, "Stage 1 Probe Device");
        for (manifest.capabilities) |kind| {
            try sink.capability(self.key(kind), h.descriptor(kind));
        }
    }

    pub fn refresh(self: *Driver, out: *h.Sink) h.DriverError!void {
        try self.cancellation.check();
        var resp: h.TransportResponse = undefined;
        try self.transport.send(.{ .key = "GET state", .timeout_ms = 3000 }, &resp);
        if (resp.status < 200 or resp.status >= 300) return error.InvalidResponse;
        const parsed = try parseStateBody(resp.body);
        if (parsed.power) |value| try out.observe(self.key(.power), .{ .boolean = value }, .confirmed, self.clock.utc_ms);
        if (parsed.brightness) |value| try out.observe(self.key(.brightness), .{ .integer = value }, .confirmed, self.clock.utc_ms);
        if (parsed.temperature) |value| try out.observe(self.key(.temperature), .{ .integer = value }, .confirmed, self.clock.utc_ms);
        if (parsed.battery) |value| try out.observe(self.key(.battery), .{ .integer = value }, .confirmed, self.clock.utc_ms);
    }

    pub fn poll(self: *Driver, out: *h.Sink, budget_ms: u32) h.DriverError!void {
        try self.cancellation.check();
        if (budget_ms == 0) return;
        var resp: h.TransportResponse = undefined;
        try self.transport.send(.{ .key = "poll", .timeout_ms = @min(budget_ms, 50) }, &resp);
        if (resp.status != 204) return error.InvalidResponse;
        _ = out;
    }

    pub fn execute(self: *Driver, cmd: h.Write) h.DriverError!h.Delivery {
        try self.cancellation.check();
        if (!std.mem.eql(u8, cmd.key.external_device, self.external_id)) return error.Unsupported;
        if (!std.mem.eql(u8, cmd.key.endpoint, "main")) return error.Unsupported;
        const req_key = switch (cmd.key.kind) {
            .power => "SET power",
            .brightness => "SET brightness",
            else => return error.Unsupported,
        };
        const remaining_ms = self.clock.remainingMs(cmd.deadline_mono_ms);
        if (remaining_ms == 0) return error.Timeout;
        h.validateValue(cmd.key.kind, cmd.value) catch return error.InvalidConfig;
        var body_buf: [64]u8 = undefined;
        const body: []const u8 = switch (cmd.value) {
            .boolean => |flag| if (flag) "true" else "false",
            .integer => |number| std.fmt.bufPrint(&body_buf, "{d}", .{number}) catch return error.InvalidConfig,
            else => return error.InvalidConfig,
        };
        var resp: h.TransportResponse = undefined;
        self.transport.send(.{ .key = req_key, .body = body, .timeout_ms = @min(remaining_ms, 3000) }, &resp) catch |err| switch (err) {
            error.Timeout => return .uncertain,
            else => return err,
        };
        if (resp.status >= 200 and resp.status < 300) return .submitted;
        if (resp.status >= 400 and resp.status < 500) return .rejected;
        return error.InvalidResponse;
    }

    pub fn deinit(self: *Driver) void {
        if (self.deinitialized) return;
        self.deinitialized = true;
        self.allocator.free(self.external_id);
        self.external_id = "";
    }
};
'''

INVALID_DRIVER = '''const std = @import("std");
const h = @import("home");

pub const manifest: h.Manifest = .{
    .id = "wrong_id",
    .name = "Invalid Stage 1 Driver",
    .link = .local_poll,
    .matches = &.{.{ .mdns = "_stage1_invalid._tcp.local." }},
    .capabilities = &.{.motion},
};

pub const Driver = struct {
    pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
        _ = input;
        return .{ .completion = .{ .token = flow.nextToken() } };
    }
    pub fn init(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Driver {
        _ = ctx;
        _ = config;
        return error.Unsupported;
    }
    pub fn enumerate(self: *Driver, sink: *h.Inventory) h.DriverError!void {
        _ = self;
        _ = sink;
    }
    pub fn refresh(self: *Driver, out: *h.Sink) h.DriverError!void {
        _ = self;
        _ = out;
    }
};
'''

CONFIG_JSON = '''[
  {
    "integration": "stage1_probe",
    "external_id": "stage1-device-1",
    "endpoint": "stage1-sim",
    "port": 8080,
    "secret_scope": "stage1_probe",
    "secret_key": "token",
    "settings": {"simulated": true}
  }
]
'''


class ExitTestFailure(Exception):
    pass


def check(condition, label, detail=""):
    if condition:
        print(f"[PASS] {label}", flush=True)
        return
    message = f"[FAIL] {label}" + (f": {detail}" if detail else "")
    print(message, flush=True)
    raise ExitTestFailure(message)


def run_cmd(args, timeout=180, env=None):
    return subprocess.run(
        [str(part) for part in args],
        cwd=str(REPO),
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def build_or_fail(label, expect_success=True, expect_texts=()):
    result = run_cmd([ZIG, "build"])
    output = (result.stdout or "") + (result.stderr or "")
    if expect_success:
        check(
            result.returncode == 0,
            label,
            f"zig build exited {result.returncode}: {output[-2000:]}",
        )
    else:
        check(
            result.returncode != 0,
            label,
            "zig build unexpectedly succeeded",
        )
        for text in expect_texts:
            check(
                text in output,
                f"{label} diagnostic contains {text}",
                output[-2000:],
            )
    return output


def clean_stage_dirs():
    for directory in (STAGE_VALID, STAGE_INVALID):
        if directory.exists() or directory.is_symlink():
            if directory.is_dir() and not directory.is_symlink():
                shutil.rmtree(directory)
            else:
                directory.unlink()


def write_stage_driver(directory, text):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "root.zig").write_text(text, encoding="utf-8")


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


def request_snapshot(conn, request_id):
    envelope = {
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
    }
    send_frame(conn, envelope)
    parts = []
    while True:
        frame = recv_frame(conn)
        if frame.get("kind") == "error":
            raise RuntimeError(f"snapshot error: {frame.get('body')}")
        if frame.get("request_id") != request_id:
            raise RuntimeError(f"unexpected request_id in snapshot response: {frame}")
        if frame.get("kind") != "snapshot":
            raise RuntimeError(f"unexpected frame kind {frame.get('kind')}")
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
            raise RuntimeError("snapshot parts are not numbered in order")
        if part["snapshot_id"] != first["snapshot_id"]:
            raise RuntimeError("snapshot_id changed between parts")
        if part["epoch"] != first["epoch"] or part["revision"] != first["revision"]:
            raise RuntimeError("snapshot metadata changed between parts")
        if part["final"] != (index == len(parts)):
            raise RuntimeError("snapshot terminal marker is not unique")
        for field in ("areas", "devices", "descriptors", "observations"):
            snapshot[field].extend(part[field])
    return snapshot


def send_command(conn, request_id, command_body):
    envelope = {
        "v": 1,
        "kind": "command",
        "request_id": request_id,
        "body": command_body,
    }
    send_frame(conn, envelope)
    while True:
        frame = recv_frame(conn)
        if frame.get("kind") == "error":
            raise RuntimeError(f"command error: {frame.get('body')}")
        if frame.get("request_id") != request_id:
            raise RuntimeError(f"unexpected request_id in command response: {frame}")
        if frame.get("kind") == "result":
            return frame["body"]


def descriptor_for_kind(snapshot, kind):
    matches = [item for item in snapshot["descriptors"] if item.get("kind") == kind]
    if len(matches) != 1:
        raise ExitTestFailure(f"expected one descriptor for {kind}, got {len(matches)}")
    return matches[0]


def observation_for_target(snapshot, target):
    matches = [item for item in snapshot["observations"] if item.get("target") == target]
    if len(matches) != 1:
        raise ExitTestFailure(f"expected one observation for {target}, got {len(matches)}")
    return matches[0]


def connect_ipc(proc, sock_path, log_path, timeout=15.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            log_text = ""
            if log_path.exists():
                log_text = log_path.read_text(encoding="utf-8", errors="replace")
            raise ExitTestFailure(
                f"homed exited early with code {proc.returncode}: {log_text[-2000:]}"
            )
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


def start_homed(tmpdir, config_path, state_path):
    sock_dir = tmpdir / "run"
    db_path = tmpdir / "home.db"
    log_path = tmpdir / "homed.log"
    env = os.environ.copy()
    env["HOME_SIMULATOR"] = "1"
    env["HOME_SIMULATOR_STATE"] = str(state_path)
    env["HOME_SECRET_STAGE1_PROBE_TOKEN"] = "stage1-sim-secret"
    log_handle = open(log_path, "ab")
    command = [
        str(HOMED),
        "--socket-dir",
        str(sock_dir),
        "--db",
        str(db_path),
        "--config",
        str(config_path),
        "--simulator-state",
        str(state_path),
        "--refresh-ms",
        "60000",
    ]
    proc = subprocess.Popen(
        command,
        cwd=str(REPO),
        env=env,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
    )
    return proc, sock_dir / "local.sock", log_path, log_handle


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


def read_sim_state(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify_probe_snapshot(snapshot, expected_power):
    devices = [
        device
        for device in snapshot["devices"]
        if device.get("name") == "Stage 1 Probe Device"
    ]
    check(len(devices) == 1, "snapshot contains the staged probe device", str(snapshot["devices"]))
    check(bool(devices[0].get("available")), "probe device is available")
    power_desc = descriptor_for_kind(snapshot, "power")
    brightness_desc = descriptor_for_kind(snapshot, "brightness")
    temperature_desc = descriptor_for_kind(snapshot, "temperature")
    battery_desc = descriptor_for_kind(snapshot, "battery")
    power_obs = observation_for_target(snapshot, power_desc["target"])
    brightness_obs = observation_for_target(snapshot, brightness_desc["target"])
    temperature_obs = observation_for_target(snapshot, temperature_desc["target"])
    battery_obs = observation_for_target(snapshot, battery_desc["target"])
    check(power_obs["value"] is expected_power, f"snapshot power value is {expected_power}", str(power_obs))
    check(brightness_obs["value"] == 50, "snapshot brightness initial value is 50", str(brightness_obs))
    check(temperature_obs["value"] == 215, "snapshot temperature initial value is 215", str(temperature_obs))
    check(battery_obs["value"] == 88, "snapshot battery initial value is 88", str(battery_obs))
    return power_desc, power_obs


def main():
    if not ZIG.exists():
        print(f"[FAIL] missing Zig compiler at {ZIG}", flush=True)
        return 1
    process = None
    log_handle = None
    connections = []
    tmpdir = None
    try:
        clean_stage_dirs()
        INTEGRATIONS.mkdir(parents=True, exist_ok=True)

        # 1. Add a new driver using only its own directory and rebuild.
        write_stage_driver(STAGE_VALID, VALID_DRIVER)
        build_or_fail("zig build discovers a driver added with only a new directory")

        help_result = run_cmd([HOMED, "--help"])
        help_text = (help_result.stdout or "") + (help_result.stderr or "")
        check(help_result.returncode == 0, "homed --help exits 0", help_text[-2000:])
        check(
            "--config" in help_text and "HOME_SIMULATOR" in help_text,
            "homed --help documents configuration and simulator options",
            help_text[-2000:],
        )

        tmpdir = Path(tempfile.mkdtemp(prefix="stage1-exit-"))
        config_path = tmpdir / "config.json"
        config_path.write_text(CONFIG_JSON, encoding="utf-8")
        state_path = tmpdir / "simulator-state.json"

        # 2. First boot: observe device, change a value, persist and confirm.
        process, sock_path, log_path, log_handle = start_homed(tmpdir, config_path, state_path)
        conn = connect_ipc(process, sock_path, log_path)
        connections.append(conn)

        snapshot = request_snapshot(conn, "req-snapshot-1")
        check(snapshot["epoch"].startswith("boot-"), "snapshot carries a boot epoch", snapshot["epoch"])
        power_desc, power_obs = verify_probe_snapshot(snapshot, False)
        first_epoch = snapshot["epoch"]
        first_revision = power_obs["revision"]
        first_power_target = power_desc["target"]
        first_device_id = [
            device for device in snapshot["devices"] if device.get("name") == "Stage 1 Probe Device"
        ][0]["id"]

        state_before = read_sim_state(state_path)
        check(state_before.get("writes") == 0, "simulator starts with zero writes", str(state_before))

        command_body = {
            "command_id": "018fd7e6-40b5-75a0-972d-44c2f78ccd78",
            "target": first_power_target,
            "value": True,
            "expected_epoch": first_epoch,
            "expected_revision": first_revision,
        }
        result = send_command(conn, "req-command-1", command_body)
        check(
            result.get("status") == "confirmed",
            "power command is confirmed by device readback",
            str(result),
        )
        check(result.get("command_id") == command_body["command_id"], "result echoes command_id", str(result))

        snapshot_after = request_snapshot(conn, "req-snapshot-2")
        _, power_obs_after = verify_probe_snapshot(snapshot_after, True)
        check(
            power_obs_after.get("quality") == "confirmed",
            "readback observation quality is confirmed",
            str(power_obs_after),
        )
        state_after = read_sim_state(state_path)
        check(
            state_after.get("writes") == 1 and state_after.get("power") is True,
            "simulator persisted exactly one write and power=true",
            str(state_after),
        )

        connections.remove(conn)
        conn.close()
        code = stop_homed(process, log_handle)
        process = None
        log_handle = None
        check(code == 0, "homed exits cleanly on SIGTERM", f"exit code {code}")

        # 3. Restart with the same database and simulator state.
        process, sock_path, log_path, log_handle = start_homed(tmpdir, config_path, state_path)
        conn = connect_ipc(process, sock_path, log_path)
        connections.append(conn)

        snapshot_restart = request_snapshot(conn, "req-snapshot-restart")
        _, restart_power_obs = verify_probe_snapshot(snapshot_restart, True)
        restart_device_id = [
            device
            for device in snapshot_restart["devices"]
            if device.get("name") == "Stage 1 Probe Device"
        ][0]["id"]
        check(restart_device_id == first_device_id, "device identity survives restart")
        check(
            snapshot_restart["epoch"] != first_epoch,
            "restart uses a new boot epoch",
            f"{first_epoch} == {snapshot_restart['epoch']}",
        )
        restart_revision = restart_power_obs.get("revision")
        check(
            isinstance(restart_revision, str) and restart_revision.isdigit(),
            "restart snapshot observation has a canonical revision",
            str(restart_revision),
        )

        state_restart = read_sim_state(state_path)
        check(state_restart.get("writes") == 1, "simulator write count survives restart", str(state_restart))

        # Identical retry: same command_id and body, even with the old epoch.
        retry_result = send_command(conn, "req-command-retry-1", command_body)
        check(
            retry_result.get("status") == "confirmed",
            "identical command_id retry returns the stored confirmed outcome",
            str(retry_result),
        )
        state_retry = read_sim_state(state_path)
        check(
            state_retry.get("writes") == 1 and state_retry.get("power") is True,
            "deduplicated retry performs no additional simulator write",
            str(state_retry),
        )

        connections.remove(conn)
        conn.close()
        code = stop_homed(process, log_handle)
        process = None
        log_handle = None
        check(code == 0, "homed exits cleanly after restart on SIGTERM", f"exit code {code}")

        # 4. Removing the directory rebuilds cleanly with zero drivers.
        shutil.rmtree(STAGE_VALID)
        build_or_fail("zig build succeeds after removing the staged driver")

        # 5. An invalid driver directory fails compilation with a named diagnostic.
        write_stage_driver(STAGE_INVALID, INVALID_DRIVER)
        build_or_fail(
            "zig build fails on an invalid driver",
            expect_success=False,
            expect_texts=(
                "stage1_invalid",
                "field 'id'",
            ),
        )
        shutil.rmtree(STAGE_INVALID)

        # 6. Final rebuild is green.
        build_or_fail("final zig build is green after cleanup")
        print("[PASS] Stage 1 exit test completed", flush=True)
        return 0
    except Exception as exc:
        print(f"[FAIL] Stage 1 exit test failed: {exc}", flush=True)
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
        clean_stage_dirs()
        if tmpdir is not None:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

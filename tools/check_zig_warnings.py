#!/usr/bin/env python3
"""Check first-party Zig files using Zig's ast-check and ZLS push diagnostics."""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.17.1"
EXCLUDE = {"vendor", ".zig-cache", "zig-cache", "zig-out", "zig-pkg", "target", "node_modules"}


def tool(name):
    local = Path.home() / ".zig" / "latest" / name
    command = os.environ.get(name.upper(), str(local) if local.is_file() else name)
    exe = shutil.which(os.path.expanduser(command))
    if not exe:
        sys.exit(f"Cannot find {command}; set {name.upper()} to {name} {VERSION}")
    version = subprocess.check_output([exe, "version"], text=True, timeout=10).strip()
    if version != VERSION:
        sys.exit(f"Expected {name} {VERSION}, got {version} from {exe}")
    return os.path.abspath(exe)


def sources():
    names = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", "*.zig"],
        timeout=15,
    )
    for name in names.split(b"\0"):
        path = Path(os.fsdecode(name))
        if EXCLUDE.isdisjoint(path.parts) and path.is_file():
            yield path


def receive(stream):
    size = None
    while (line := stream.readline()) != b"\r\n":
        if not line:
            sys.exit("Unexpected EOF from ZLS")
        key, _, value = line.partition(b":")
        if key.lower() == b"content-length":
            size = int(value)
    if not size or size < 0:
        sys.exit("Invalid ZLS Content-Length")
    body = stream.read(size)
    if len(body) != size:
        sys.exit("Truncated ZLS message")
    return json.loads(body)


def check(server, zig):
    opened = {}
    failures = 0
    deadline = time.monotonic() + 120

    def send(method, params=None, **fields):
        # Bound both blocked pipe writes and missing replies, even amid log traffic.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            sys.exit("ZLS check timed out")
        signal.setitimer(signal.ITIMER_REAL, min(20, remaining))
        body = json.dumps(dict(jsonrpc="2.0", method=method, params=params, **fields)).encode()
        server.stdin.write(f"Content-Length: {len(body)}\r\n\r\n".encode())
        server.stdin.write(body)
        server.stdin.flush()

    def wait_for(expected):
        nonlocal failures
        while True:
            msg = receive(server.stdout)
            if "error" in msg:
                sys.exit(f"ZLS error: {msg['error']}")
            if "id" in msg:
                if msg["id"] != expected or "result" not in msg:
                    sys.exit(f"Unexpected ZLS reply while waiting for {expected}")
                return
            method, params = msg["method"], msg["params"]
            if method in ("window/logMessage", "window/showMessage") and params["type"] == 1:
                sys.exit(f"ZLS error: {params['message']}")
            if method != "textDocument/publishDiagnostics":
                continue
            path = opened.get(unquote(params["uri"]))
            if path is None:
                continue
            for diag in params["diagnostics"]:
                severity = diag.get("severity")
                if severity not in (1, 2):
                    continue
                start = diag["range"]["start"]
                location = f"{path}:{start['line'] + 1}:{start['character'] + 1}"
                level = "error" if severity == 1 else "warning"
                print(f"{location}: {level}: {diag['message']}", file=sys.stderr)
                failures += 1
            if path == expected:
                return

    send("initialize", {
        "processId": os.getpid(), "rootUri": ROOT.as_uri(),
        "capabilities": {"textDocument": {"publishDiagnostics": {}}},
        "initializationOptions": {"zig_exe_path": zig, "prefer_ast_check_as_child_process": True,
                                  "warn_style": True},
    }, id=1)
    wait_for(1)
    send("initialized", {})
    # One open at a time: an empty publication counts, but only for its own URI.
    for path in sources():
        uri = (ROOT / path).as_uri()
        opened[unquote(uri)] = path
        send("textDocument/didOpen", {"textDocument": {
            "uri": uri, "languageId": "zig", "version": 1, "text": path.read_text(encoding="utf-8"),
        }})
        wait_for(path)
    send("shutdown", id=2)
    wait_for(2)
    send("exit")
    if server.wait(timeout=10) != 0:
        sys.exit(f"ZLS exited with status {server.returncode}")
    if not opened:
        sys.exit("No project Zig files found")
    print(f"Zig/ZLS {VERSION}: {len(opened)} files, {failures} errors or warnings")
    return failures != 0


def timeout(signum, frame):
    sys.exit("Timed out waiting for ZLS")


def main():
    os.chdir(ROOT)
    zig, zls = tool("zig"), tool("zls")
    signal.signal(signal.SIGALRM, timeout)
    with subprocess.Popen([zls], stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True) as server:
        try:
            return check(server, zig)
        finally:
            signal.alarm(0)
            if server.poll() is None:
                os.killpg(server.pid, signal.SIGKILL)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Zig/ZLS check failed: {error}")

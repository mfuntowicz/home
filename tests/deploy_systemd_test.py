#!/usr/bin/env python3
"""Offline deployment checks for the homed/dnsd systemd units and configs.

No root privileges, production listeners, DNS traffic or hardware are required.
The optional --dnsd argument points at a built host binary for config validation
and a loopback Type=notify readiness check.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"
UNIT_DIR = DEPLOY / "systemd"
CONFIG_DIR = DEPLOY / "config"
DOCS = ROOT / "docs" / "systemd.md"


def parse_unit(path: Path) -> dict[str, dict[str, list[str]]]:
    sections: dict[str, dict[str, list[str]]] = {}
    current = "Unit"
    logical: list[str] = []
    pending = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if pending:
            line = pending + line
            pending = ""
        if line.endswith("\\"):
            pending = line[:-1].rstrip()
            continue
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        logical.append(line)
    if pending:
        logical.append(pending)
    for line in logical:
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, {})
            continue
        if "=" not in line:
            raise AssertionError(f"{path}: malformed unit line {line!r}")
        key, value = line.split("=", 1)
        sections.setdefault(current, {}).setdefault(key.strip(), []).append(value.strip())
    return sections


def values(unit: dict[str, dict[str, list[str]]], section: str, key: str) -> list[str]:
    return unit.get(section, {}).get(key, [])


def value(unit: dict[str, dict[str, list[str]]], section: str, key: str) -> str:
    found = values(unit, section, key)
    if len(found) != 1:
        raise AssertionError(f"expected one [{section}] {key}=, found {found!r}")
    return found[0]


def tokens(unit: dict[str, dict[str, list[str]]], section: str, key: str) -> set[str]:
    out: set[str] = set()
    for item in values(unit, section, key):
        out.update(item.split())
    return out


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def load_unit(name: str) -> dict[str, dict[str, list[str]]]:
    path = UNIT_DIR / name
    require(path.is_file(), f"missing systemd unit {path.relative_to(ROOT)}")
    return parse_unit(path)


def test_dnsd_unit() -> None:
    unit = load_unit("dnsd.service")
    require("dnsd" in value(unit, "Unit", "Description").lower(), "dnsd.service description")
    require("network-online.target" in tokens(unit, "Unit", "After"), "dnsd After network-online")
    require("network-online.target" in tokens(unit, "Unit", "Wants"), "dnsd Wants network-online")
    require(value(unit, "Service", "Type") == "notify", "dnsd must use Type=notify readiness")
    require(value(unit, "Service", "NotifyAccess") == "main", "dnsd must notify as main")
    require(value(unit, "Service", "User") == "dnsd", "dnsd must run as user dnsd")
    require(value(unit, "Service", "Group") == "dnsd", "dnsd must run as group dnsd")
    require(value(unit, "Service", "Restart") == "on-failure", "dnsd must restart on failure")
    require(int(value(unit, "Service", "RestartSec")) >= 1, "dnsd RestartSec")
    require(int(value(unit, "Service", "TimeoutStopSec")) >= 5, "dnsd TimeoutStopSec")

    pre = values(unit, "Service", "ExecStartPre")
    require(len(pre) == 2, "dnsd must have little-core pin and config-validation ExecStartPre entries")
    require(pre[0] == "+/opt/home/bin/detect-little-cores.sh dnsd.service", "dnsd little-core pin ExecStartPre")
    require(pre[1].startswith("/opt/home/bin/dnsd validate-config --config /etc/dnsd/dnsd.json"), "dnsd ExecStartPre")
    start = values(unit, "Service", "ExecStart")
    require(len(start) == 1, "dnsd must have one ExecStart")
    require(start[0].startswith("/opt/home/bin/dnsd serve --config /etc/dnsd/dnsd.json --listen 1"), "dnsd ExecStart")
    require(values(unit, "Service", "EnvironmentFile") == [], "dnsd should use one explicit config source, not env duplication")

    require("CAP_NET_BIND_SERVICE" in tokens(unit, "Service", "CapabilityBoundingSet"), "dnsd capability bounding set")
    require("CAP_NET_BIND_SERVICE" in tokens(unit, "Service", "AmbientCapabilities"), "dnsd ambient capability")
    require("CAP_NET_BIND_SERVICE" in value(unit, "Service", "CapabilityBoundingSet"), "dnsd only needs bind capability")
    require(token_or_empty(unit, "Service", "CapabilityBoundingSet") == {"CAP_NET_BIND_SERVICE"}, "dnsd capability set must be minimal")
    require(token_or_empty(unit, "Service", "AmbientCapabilities") == {"CAP_NET_BIND_SERVICE"}, "dnsd ambient capability must be minimal")

    for key, expected in {
        "NoNewPrivileges": "yes",
        "ProtectSystem": "strict",
        "ProtectHome": "yes",
        "PrivateTmp": "yes",
        "PrivateDevices": "yes",
        "ProtectKernelTunables": "yes",
        "ProtectKernelModules": "yes",
        "ProtectControlGroups": "yes",
        "ProtectKernelLogs": "yes",
        "RestrictSUIDSGID": "yes",
        "LockPersonality": "yes",
        "RestrictNamespaces": "yes",
        "RestrictRealtime": "yes",
        "ProtectClock": "yes",
        "ProtectHostname": "yes",
        "ProtectProc": "invisible",
        "ProcSubset": "pid",
        "MemoryDenyWriteExecute": "yes",
        "SystemCallErrorNumber": "EPERM",
        "LimitCORE": "0",
    }.items():
        require(value(unit, "Service", key) == expected, f"dnsd hardening {key}={expected}")
    filters = values(unit, "Service", "SystemCallFilter")
    require(filters == [
        "@system-service io_uring_setup io_uring_enter io_uring_register",
        "~@privileged @resources",
    ], f"unexpected dnsd SystemCallFilter entries: {filters!r}")
    require(token_or_empty(unit, "Service", "SystemCallFilter") == {
        "@system-service", "io_uring_setup", "io_uring_enter", "io_uring_register",
        "~@privileged", "@resources",
    }, "dnsd syscall filter must allow system-service and explicit io_uring syscalls, denying privileged/resources")
    families = tokens(unit, "Service", "RestrictAddressFamilies")
    require({"AF_INET", "AF_INET6"} <= families, "dnsd must allow IPv4/IPv6 sockets")
    require("AF_PACKET" not in families, "dnsd must not allow packet sockets")
    require("multi-user.target" in tokens(unit, "Install", "WantedBy"), "dnsd install target")


def token_or_empty(unit: dict[str, dict[str, list[str]]], section: str, key: str) -> set[str]:
    return tokens(unit, section, key) if values(unit, section, key) else set()


def test_little_core_script() -> None:
    script = UNIT_DIR / "detect-little-cores.sh"
    require(script.is_file(), "missing detect-little-cores.sh")
    require(os.access(script, os.X_OK), "detect-little-cores.sh must be executable")
    text = script.read_text(encoding="utf-8")
    require(text.startswith("#!/bin/bash\n"), "detect-little-cores.sh must use #!/bin/bash")
    require("AllowedCPUs=" in text, "detect-little-cores.sh must set AllowedCPUs")
    require("set -euo pipefail" in text, "detect-little-cores.sh must fail closed")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cpu_root = root / "cpu"
        for cpu, capacity in ((0, 1024), (1, 1024), (2, 446), (3, 446)):
            cpu_dir = cpu_root / f"cpu{cpu}"
            cpu_dir.mkdir(parents=True)
            (cpu_dir / "cpu_capacity").write_text(f"{capacity}\n", encoding="utf-8")
        fake = root / "fake-systemctl"
        captured = root / "captured"
        fake.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CAPTURE\"\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        env = os.environ.copy()
        env.update({
            "DNSD_CPU_SYSFS": str(cpu_root),
            "DNSD_SYSTEMCTL": str(fake),
            "CAPTURE": str(captured),
        })
        proc = subprocess.run([str(script), "dnsd.service"], capture_output=True, text=True, env=env)
        require(proc.returncode == 0, f"little-core script failed: {proc.stderr or proc.stdout}")
        args = captured.read_text(encoding="utf-8").splitlines()
        require(args == ["set-property", "--runtime", "dnsd.service", "AllowedCPUs=2,3"],
                f"unexpected set-property args: {args!r}")
        bad = subprocess.run([str(script), "bad;unit"], capture_output=True, text=True, env=env)
        require(bad.returncode != 0, "little-core script must reject invalid unit names")

    makefile = ROOT / "Makefile"
    require(makefile.is_file(), "missing Makefile")
    make_text = makefile.read_text(encoding="utf-8")
    require("dnsd-cortex-a55:" in make_text and "-Dcpu=cortex_a55" in make_text,
            "Makefile must provide dnsd-cortex-a55 target")


def test_homed_starts_dnsd_without_tied_lifetime() -> None:
    homed = load_unit("homed.service")
    dnsd = load_unit("dnsd.service")
    require("dnsd.service" in tokens(homed, "Unit", "Wants"), "homed must pull dnsd with Wants")
    require("dnsd.service" in tokens(homed, "Unit", "After"), "homed must order after dnsd")
    require("network.target" in tokens(homed, "Unit", "Wants"), "homed retains network Wants")
    require("home-http-transport.service" in tokens(homed, "Unit", "Wants"), "homed retains transport Wants")
    for key in ("Requires", "Requisite", "BindsTo", "PartOf"):
        require("dnsd.service" not in tokens(homed, "Unit", key), f"homed must not {key} dnsd")
    for key in ("Requires", "Requisite", "BindsTo", "PartOf"):
        require("homed.service" not in tokens(dnsd, "Unit", key), f"dnsd must not {key} homed")
    require("dnsd.service" in value(homed, "Unit", "Wants").split(), "homed starts dnsd if inactive")


def test_assistant_lifetime() -> None:
    homed = load_unit("homed.service")
    name = "homed-assistant.service"
    require(name in tokens(homed, "Unit", "Wants"), "starting homed must pull in the assistant")
    for key in ("After", "Requires", "Requisite", "BindsTo", "PartOf"):
        require(name not in tokens(homed, "Unit", key), f"homed must not {key} the assistant")

    unit = load_unit(name)
    require("Install" not in unit, "the assistant must not have an independent boot target")
    for key in ("After", "BindsTo", "PartOf"):
        require("homed.service" in tokens(unit, "Unit", key), f"assistant needs {key}=homed.service")
    require(value(unit, "Service", "Type") == "notify", "wait for assistant readiness")
    require(value(unit, "Service", "NotifyAccess") == "main", "accept notifications only from the worker")
    for key in ("TimeoutStartSec", "WatchdogSec"):
        require(value(unit, "Service", key) == "180", f"bound assistant {key}")
    require(0 < int(value(unit, "Service", "TimeoutStopSec")) <= 15, "bound controller shutdown")
    require(value(unit, "Service", "Restart") == "on-failure", "restart crashed or stalled workers")
    require(1 <= int(value(unit, "Service", "RestartSec")) <= 30, "pace assistant retries")
    require(value(unit, "Unit", "StartLimitIntervalSec") == "0", "keep recovering after repeated crashes")


def test_assistant_runtime() -> None:
    unit = load_unit("homed-assistant.service")
    model = "/opt/home/models/lfm3-omni/backbone/LFM3-Omni-2B-Q4_0.gguf"
    tokenizer = "/opt/home/models/lfm3-omni/base/tokenizer.json"
    dsp = "/opt/home/lib"
    require(value(unit, "Service", "ExecStart") == "/opt/home/bin/omni-infer --serve --hexagon-int8",
            "serve on the NPU, not a CPU fallback or a one-shot tool")
    require({model, tokenizer, f"{dsp}/libhome_omni_skel.so"} <= set(values(unit, "Unit", "ConditionFileNotEmpty")),
            "skip startup without the provisioned model, tokenizer or DSP image")
    require(set(values(unit, "Service", "Environment")) == {
        f"HOME_LFM3_BACKBONE={model}", f"HOME_LFM3_TOKENIZER={tokenizer}", f"DSP_LIBRARY_PATH={dsp}",
    }, "assistant must use the provisioned files without controller credentials")
    for key in ("EnvironmentFile", "LoadCredential", "LoadCredentialEncrypted", "PassEnvironment"):
        require(not values(unit, "Service", key), f"assistant must not import {key}")
    for key, expected in {
        "User": "homed-assistant",
        "Group": "homed-assistant",
        "RuntimeDirectory": "homed-assistant",
        "RuntimeDirectoryMode": "0750",
        "UMask": "0007",
        "LimitCORE": "0",
        "NoNewPrivileges": "yes",
        "CapabilityBoundingSet": "",
        "AmbientCapabilities": "",
        "ProtectSystem": "strict",
        "ProtectHome": "yes",
        "RestrictAddressFamilies": "AF_UNIX",
        "PrivateNetwork": "yes",
        "DevicePolicy": "closed",
        "SupplementaryGroups": "fastrpc",
    }.items():
        require(value(unit, "Service", key) == expected, f"assistant isolation {key}={expected}")
    hidden = {path.removeprefix("-") for path in tokens(unit, "Service", "InaccessiblePaths")}
    require({"/etc/home", "/var/lib/home", "/run/homed", "/run/home-http-transport"} <= hidden,
            "the inference worker must not see controller credentials, state or privileged sockets")
    require(values(unit, "Service", "PrivateDevices") in ([], ["no"]), "FastRPC needs the host device nodes")
    # Successful VENTUNO Q trace (qcom-fastrpc1 1.0.15): openat(..., O_RDONLY |
    # O_NONBLOCK) for domain 3, then O_RDONLY | O_CLOEXEC for rpcmem.
    # The unsigned PD still uses the -secure node; its sibling is not equivalent.
    required = {"/dev/fastrpc-cdsp-secure r", "/dev/dma_heap/system r"}
    allowed = set(values(unit, "Service", "DeviceAllow"))
    require(required == allowed,
            f"FastRPC needs exactly these read-only device grants: {sorted(required)}; got {sorted(allowed)}")


def test_janitor_socket() -> None:
    name = "homed-janitor.socket"
    unit = load_unit(name)
    require({key for key in unit.get("Socket", {}) if key.startswith("Listen")} == {"ListenStream"},
            "Janitor must have only a Unix stream listener")
    for key, expected in {
        "ListenStream": "/run/home-janitor.sock",
        "FileDescriptorName": "janitor",
        "Service": "homed-assistant.service",
        "SocketUser": "root",
        "SocketGroup": "home-http-connect",
        "SocketMode": "0660",
    }.items():
        require(value(unit, "Socket", key) == expected, f"Janitor needs {key}={expected}")
    require(values(unit, "Socket", "Accept") in ([], ["no"]),
            "the resident worker must inherit the listener, not individual connections")

    for path in UNIT_DIR.glob("*.service"):
        service = parse_unit(path)
        for key in ("Wants", "Requires", "Requisite", "BindsTo", "Upholds"):
            require(name not in tokens(service, "Unit", key), f"{path.name} must not {key} {name}")
        require(name not in tokens(service, "Service", "Sockets"), f"{path.name} must not pull in {name}")
        require(name not in tokens(service, "Install", "Also"), f"{path.name} must not enable {name}")

    connector = load_unit("home-http-connect.service")
    for key in ("User", "Group"):
        require(value(connector, "Service", key) == "home-http-connect", f"connector {key} must stay isolated")
    require(tokens(connector, "Service", "SupplementaryGroups") <= {"home-ipc"},
            "the connector must not gain access to the trusted CLI or accelerator devices")
    for line in values(connector, "Service", "Environment"):
        require("HOME_HTTP_JANITOR=1" not in shlex.split(line), "Janitor must require explicit opt-in")


def test_sysusers_identity() -> None:
    text = (UNIT_DIR / "home-users.conf").read_text(encoding="utf-8")
    user_lines = [line.strip() for line in text.splitlines() if line.strip().startswith("u ")]
    require(any(line.split()[1] == "dnsd" for line in user_lines), "sysusers must define dnsd user")
    require("m dnsd home-ipc" not in text, "dnsd must not join the home IPC socket group")
    require("m dnsd home-http-transport" not in text, "dnsd must not join the transport group")
    require(any(line.split()[1] == "homed-assistant" and line.endswith("/usr/sbin/nologin")
                for line in user_lines), "sysusers must define the unprivileged assistant account")
    memberships = [fields[1:] for line in text.splitlines() if (fields := line.split()) and fields[0] == "m"]
    require(any(line.split()[1] == "home-http-connect" for line in user_lines),
            "sysusers must provision the connector's private socket group")
    require(all(pair == ["home-http-connect", "home-ipc"] for pair in memberships if "home-http-connect" in pair),
            "do not share the connector group or grant the connector additional group access")
    require([pair for pair in memberships if "homed-assistant" in pair] == [["homed", "homed-assistant"]],
            "only homed may join the assistant group; the assistant must not join controller groups")


def load_json(path: Path) -> dict:
    require(path.is_file(), f"missing config example {path.relative_to(ROOT)}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{path}: invalid JSON: {exc}") from exc


def check_explicit_listener_view(config: dict, name: str, expected_port: int, view_name: str, prefix: str) -> None:
    listeners = config.get("listeners")
    require(isinstance(listeners, list) and listeners, f"{name}: listeners must be explicit")
    listener_ids = {item.get("id") for item in listeners if isinstance(item, dict)}
    require(1 in listener_ids, f"{name}: listener id 1 must be explicit")
    listener = next(item for item in listeners if item.get("id") == 1)
    require(listener.get("port") == expected_port, f"{name}: listener 1 port {expected_port}")
    require(listener.get("address") not in ("0.0.0.0", "::", None, ""), f"{name}: listener 1 must be concrete")
    views = config.get("views")
    require(isinstance(views, list) and views, f"{name}: views must be explicit")
    view = next((item for item in views if isinstance(item, dict) and item.get("name") == view_name), None)
    require(view is not None, f"{name}: expected view {view_name}")
    trusted = view.get("trusted")
    require(isinstance(trusted, list) and trusted, f"{name}: view {view_name} must trust a prefix")
    require(any(isinstance(item, dict) and item.get("prefix") == prefix and item.get("listener_id") == 1 for item in trusted),
            f"{name}: view {view_name} must bind trusted prefix {prefix} to listener 1")
    upstream = config.get("public_upstream")
    require(isinstance(upstream, dict), f"{name}: public_upstream must be explicit")
    require(upstream.get("transport") in ("tls", "dot") and upstream.get("port") == 853,
            f"{name}: FDN must use DNS-over-TLS on TCP 853")
    require("path" not in upstream, f"{name}: DoT has no HTTP request path")
    require(upstream.get("tls_server_name") == "ns0.fdn.fr" and upstream.get("address") == "80.67.169.12",
            f"{name}: FDN bootstrap IP and TLS identity must match")
    protected = set(config.get("protected_prefixes", []))
    protected_suffixes = set(config.get("protected_suffixes", []))
    require("home.arpa." in protected_suffixes, f"{name}: home.arpa. protected suffix")
    require("local." in protected_suffixes, f"{name}: local. protected suffix")
    require(prefix in protected, f"{name}: trusted LAN prefix must be protected")


def test_config_examples(dnsd_bin: str | None) -> None:
    loopback = load_json(CONFIG_DIR / "dnsd.json.example")
    check_explicit_listener_view(loopback, "dnsd.json.example", 1053, "home", "127.0.0.0/8")
    lan = load_json(CONFIG_DIR / "dnsd-lan.json.example")
    check_explicit_listener_view(lan, "dnsd-lan.json.example", 53, "home-lan", "192.0.2.0/24")
    require(lan["listeners"][0]["address"] == "192.0.2.10", "LAN example must show a concrete documentation address")
    if dnsd_bin:
        for path in (CONFIG_DIR / "dnsd.json.example", CONFIG_DIR / "dnsd-lan.json.example"):
            proc = subprocess.run([dnsd_bin, "validate-config", "--config", str(path)], capture_output=True, text=True)
            require(proc.returncode == 0, f"validate-config failed for {path.name}: {proc.stderr or proc.stdout}")


def test_public_transport(dnsd_bin: str) -> None:
    config = load_json(ROOT / "dnsd/docs/fdn-dot.config.json")
    upstream = config["public_upstream"]
    with tempfile.TemporaryDirectory(prefix="dnsd-transport-") as tmp:
        path = Path(tmp) / "config.json"
        for transport, port, extra, expected in (
            (None, 853, {}, 0),
            ("tls", 853, {}, 0),
            ("dot", 853, {}, 0),
            ("doh", 443, {}, 1),
            ("doh", 443, {"path": "/dns-query"}, 1),
            ("tls", 853, {"path": "/dns-query"}, 1),
            ("udp", 53, {}, 1),
            ("tcp", 53, {}, 1),
        ):
            candidate = {**upstream, "port": port, **extra}
            if transport is None:
                del candidate["transport"]
            else:
                candidate["transport"] = transport
            path.write_text(json.dumps({**config, "public_upstream": candidate}), encoding="utf-8")
            proc = subprocess.run([dnsd_bin, "validate-config", "--config", str(path)], capture_output=True, text=True)
            require(proc.returncode == expected,
                    f"{transport=} {extra=}: expected exit {expected}, got {proc.returncode}: {proc.stderr or proc.stdout}")


def test_docs() -> None:
    require(DOCS.is_file(), "missing docs/systemd.md")
    text = DOCS.read_text(encoding="utf-8")
    for needle in (
        "dnsd.service",
        "/etc/dnsd/dnsd.json",
        "CAP_NET_BIND_SERVICE",
        "Type=notify",
        "detect-little-cores.sh",
        "AllowedCPUs",
        "Wants=dnsd.service",
        "systemctl stop dnsd.service",
        "systemctl restart homed.service",
        "systemctl disable --now dnsd.service",
        "udp", "tcp", "53",
        "independent",
    ):
        require(needle in text, f"docs/systemd.md missing {needle!r}")
    require("does not duplicate listener or view" in text or "single source" in text, "docs must state single config source")
    require("homed continues" in text or "homed still starts" in text, "docs must state failure semantics")


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run_notify_case(dnsd_bin: str, root: Path, bind_address: str, notify_env: str) -> None:
    config = {
        "listeners": [{"id": 1, "address": "127.0.0.1", "port": free_loopback_port()}],
        "views": [{
            "name": "home",
            "id": 10,
            "local_suffix": "home.arpa.",
            "trusted": [{"prefix": "127.0.0.0/8", "listener_id": 1}],
        }],
        "protected_prefixes": ["127.0.0.0/8"],
        "protected_suffixes": ["home.arpa.", "local."],
    }
    config_path = root / "dnsd.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    notify.bind(bind_address)
    notify.settimeout(5.0)
    env = os.environ.copy()
    env["NOTIFY_SOCKET"] = notify_env
    proc = subprocess.Popen(
        [dnsd_bin, "serve", "--config", str(config_path), "--listen", "1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )
    try:
        deadline = time.monotonic() + 5.0
        ready = False
        while time.monotonic() < deadline:
            try:
                data, _ = notify.recvfrom(4096)
            except socket.timeout:
                break
            if b"READY=1" in data:
                ready = True
                break
        require(ready, f"dnsd did not send sd_notify READY=1 (stderr={proc.stderr.read() if proc.poll() is not None else 'running'})")
        require(proc.poll() is None, "dnsd exited after readiness")
        proc.terminate()
        proc.wait(timeout=5)
        require(proc.returncode == 0, f"dnsd did not exit cleanly on SIGTERM: {proc.returncode}")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        notify.close()


def test_notify_readiness(dnsd_bin: str) -> None:
    with tempfile.TemporaryDirectory(prefix="dnsd-deploy-") as tmp:
        root = Path(tmp)
        run_notify_case(dnsd_bin, root, str(root / "notify.sock"), str(root / "notify.sock"))
        abstract_name = f"dnsd-deploy-{os.getpid()}-{time.monotonic_ns()}"
        run_notify_case(dnsd_bin, root, "\0" + abstract_name, "@" + abstract_name)


def run(arguments: list[str]) -> int:
    failures = 0
    tests = [
        ("dnsd unit", test_dnsd_unit),
        ("little-core pinning script", test_little_core_script),
        ("homed/dnsd lifetime", test_homed_starts_dnsd_without_tied_lifetime),
        ("homed/assistant lifetime", test_assistant_lifetime),
        ("assistant NPU and isolation", test_assistant_runtime),
        ("optional private Janitor socket", test_janitor_socket),
        ("sysusers identity", test_sysusers_identity),
        ("config examples", lambda: test_config_examples(ARGS.dnsd)),
        ("deployment docs", test_docs),
    ]
    if ARGS.dnsd:
        tests.append(("DoT-only public upstream", lambda: test_public_transport(ARGS.dnsd)))
        tests.append(("sd_notify readiness", lambda: test_notify_readiness(ARGS.dnsd)))
    else:
        print("skip: sd_notify readiness (pass --dnsd PATH)")
    for name, test in tests:
        try:
            test()
            print(f"ok: {name}")
        except Exception as exc:  # noqa: BLE001 - report every deployment failure
            failures += 1
            print(f"FAIL: {name}: {exc}")
    return 1 if failures else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dnsd", help="built dnsd executable for config validation and readiness test")
    ARGS = parser.parse_args()
    sys.exit(run(sys.argv[1:]))

#!/usr/bin/env python3
"""Run resolver_bench.py and audit the declared client path and upstreams.

This sends real queries. It never reconfigures a resolver or flushes a cache.
Upstream identities and path facts are public declarations, not live discovery.
"""

from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import IPv4Address, ip_address
from pathlib import Path
import argparse
import json
import re
import subprocess
import sys

import resolver_bench as bench


# Leave omitted options to the paired runner, which records their effective values.
SCHEDULE = {"seed": (0, 2**64 - 1), "rounds": (1, 64), "tcp-rounds": (1, 8),
            "timeout-ms": (10, 3000), "retries": (0, 2), "concurrency": (1, 8)}


def nonempty(text):
    if not text.strip():
        raise argparse.ArgumentTypeError("expected a nonempty declaration")
    return text.strip()


def identity(text):
    value = nonempty(text).lower().replace(".:", ":")
    return value[:-4] + "/dot" if value.endswith("/tls") else value


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in bench.RESOLVERS:
        parser.add_argument("--" + name, type=bench.endpoint, required=True, metavar="IPv4:port")
        parser.add_argument(f"--{name}-upstream", type=identity, required=True, metavar="TEXT",
                            help="public resolver identity, e.g. ns0.fdn.fr:853/dot (no secrets)")
    parser.add_argument("--output", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--dnsd-config", type=Path, metavar="FILE", help="inspect dnsd JSON upstream facts")
    parser.add_argument("--pihole-config-summary", metavar="TEXT", help="hash only; use @FILE for file contents")
    parser.add_argument("--path-class", type=nonempty, required=True,
                        help="loopback-same-host, same-host (same IP), or another class for an unfair run")
    parser.add_argument("--client-host", type=nonempty)
    parser.add_argument("--equivalent-path", nargs="?", const="", metavar="REASON",
                        help="attest equivalent client paths; optionally describe why")
    parser.add_argument("--path-evidence", type=Path, metavar="FILE",
                        help="nonempty JSON object of public route/interface/RTT facts, copied into the report")
    for name, bounds in SCHEDULE.items():
        parser.add_argument("--" + name, type=bench.bounded(*bounds))
    args = parser.parse_args()
    if args.pihole == args.dnsd:
        parser.error("select two different endpoints")
    try:
        args.output.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        parser.error("output directory already exists")
    return args


def endpoint_facts(item, public=False):
    if not isinstance(item, dict):
        raise ValueError("expected upstream object")
    if not public and "endpoint" in item:
        if "address" in item or "port" in item or not isinstance(item["endpoint"], str):
            raise ValueError("invalid destination")
        address, sep, port = item["endpoint"].replace("]:", "]#").partition("#")
        address = address.removeprefix("[").removesuffix("]")
        port = int(port) if sep else 53
    else:
        address = item["address"]
        port = item["port"] if public else item.get("port", 53)
    if not isinstance(address, str) or "%" in address or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid address or port")
    facts = dict(address=str(ip_address(address)), port=port)
    if public:
        transport = item.get("transport", "tls")
        if transport not in ("udp", "tcp", "tls", "dot", "doh", "doq"):
            raise ValueError("invalid transport")
        facts["transport"] = "dot" if transport == "tls" else transport
        if transport not in ("udp", "tcp") and "tls_server_name" in item:
            name = item["tls_server_name"]
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9.-]+", name):
                raise ValueError("invalid TLS name")
            facts["tls_server_name"] = name.lower().removesuffix(".")
    return facts


def config_facts(config):
    # Destinations are conditional LAN routes, not evidence of a public upstream.
    destinations = config.get("destinations", [])
    if not isinstance(destinations, list):
        raise ValueError("expected destinations array")
    return dict(public_upstream=endpoint_facts(config["public_upstream"], True) if "public_upstream" in config else None,
                destinations=[endpoint_facts(item) for item in destinations])


def matches_config(declared, facts):
    public = facts["public_upstream"]
    if not public:
        return False
    address = public["address"]
    hosts = [f"[{address}]" if ":" in address else address]
    if "tls_server_name" in public:
        hosts.append(public["tls_server_name"])
    return any(declared == f"{host}:{public['port']}/{public['transport']}" for host in hosts)


def evidence(path, label, reasons, extract=None):
    if path is None:
        return None
    try:
        data = path.read_bytes()
    except OSError as exc:
        reasons.append(label + ("_missing" if isinstance(exc, FileNotFoundError) else "_unreadable"))
        return None
    result = dict(sha256=sha256(data).hexdigest())
    try:
        obj = json.loads(data)
        if not isinstance(obj, dict) or not obj:
            raise ValueError("expected nonempty object")
        result["facts"] = extract(obj) if extract else obj
    except (ValueError, KeyError, RecursionError):
        reasons.append(label + "_invalid")
    return result


def summary_digest(value, reasons):
    if value is None:
        return None
    try:
        data = Path(value[1:]).read_bytes() if value.startswith("@") else value.encode("utf-8")
    except OSError:
        reasons.append("pihole_config_summary_unreadable")
        return None
    return sha256(data).hexdigest()


def path_declaration(args, endpoints, reasons):
    path_class = args.path_class.lower()
    hosts = (args.pihole[0], args.dnsd[0])
    basis = None
    if path_class in ("loopback", "loopback-same-host") and all(IPv4Address(h).is_loopback for h in hosts):
        basis = "both_loopback"
    elif path_class == "same-host" and hosts[0] == hosts[1]:
        basis = "same_address"
    proof = evidence(args.path_evidence, "path_evidence", reasons)
    facts = (proof or {}).get("facts", {})
    attested = args.equivalent_path is not None
    if (not attested or not basis or facts.get("equivalent_path", True) is not True
            or facts.get("path_class", path_class) != path_class or facts.get("endpoints", endpoints) != endpoints
            or (args.client_host and facts.get("client_host", args.client_host) != args.client_host)):
        reasons.append("path_not_equivalent")
    return dict(path_class=path_class, client_host=args.client_host, equivalent_path=attested,
                reason=args.equivalent_path or None, basis=basis, evidence=proof)


def run_paired(args, endpoints):
    directory = args.output / "paired"
    command = [sys.executable, "-B", bench.__file__, "--output", directory]
    for name, endpoint in endpoints.items():
        command.extend(("--" + name, endpoint))
    for name in SCHEDULE:
        value = getattr(args, name.replace("-", "_"))
        if value is not None:
            command.extend(("--" + name, str(value)))
    result = subprocess.run(command, stdout=subprocess.DEVNULL)
    path = directory / "summary.json"
    if not path.is_file():
        return dict(status="failed", exit_code=result.returncode)
    data = path.read_bytes()
    summary = json.loads(data)
    summary.update(summary_sha256=sha256(data).hexdigest(), exit_code=result.returncode)
    # Keep probes and stage totals. Detailed breakdowns stay in the original file.
    for transport in ("udp", "tcp"):
        for stage, stats in summary[transport].items():
            if stage != "probe":
                del stats["categories"], stats["sinkhole_outcomes"]
    return summary


def print_summary(paired, status, reasons):
    print("Transport Stage         Pi-hole p50   p95    dnsd p50   p95  (ms)")
    for transport in ("udp", "tcp"):
        for stage, stats in paired.get(transport, {}).items():
            if stage in ("probe", "warmup"):
                continue
            values = []
            for name in bench.RESOLVERS:
                overall = stats["overall"].get(name, {})
                for key in ("p50_ns", "p95_ns"):
                    ns = overall.get(key)
                    values.append(f"{ns / 1e6:8.3f}" if ns is not None else f"{'-':>8}")
            print(f"{transport:<9} {stage:<15} " + " ".join(values))
    print(f"Paired: {paired['status']}  Fairness: {status}" + (f" ({', '.join(reasons)})" if reasons else ""))


def main():
    args = arguments()
    endpoints = {name: "%s:%d" % getattr(args, name) for name in bench.RESOLVERS}
    reasons = []
    if args.dnsd_upstream != args.pihole_upstream:
        reasons.append("upstream_mismatch")
    config = evidence(args.dnsd_config, "dnsd_config", reasons, config_facts)
    if config and "facts" in config and not matches_config(args.dnsd_upstream, config["facts"]):
        reasons.append("dnsd_config_mismatch")
    report = dict(schema_version=1, timestamp=datetime.now(timezone.utc).isoformat(), endpoints=endpoints,
                  upstreams=dict(pihole=args.pihole_upstream, dnsd=args.dnsd_upstream), dnsd_config=config,
                  pihole_config_summary_sha256=summary_digest(args.pihole_config_summary, reasons),
                  path=path_declaration(args, endpoints, reasons))
    paired = run_paired(args, endpoints)
    exit_code = 2 if reasons else 0
    if paired["exit_code"] or paired["status"] != "complete":
        reasons.append("paired_incomplete")
        exit_code = exit_code or 1
    status = "unfair" if reasons else "fair"
    report.update(status=status, reasons=reasons, paired=paired)
    with (args.output / "fairness.json").open("x", encoding="utf-8") as out:
        json.dump(report, out, indent=2)
        out.write("\n")
    print_summary(paired, status, reasons)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

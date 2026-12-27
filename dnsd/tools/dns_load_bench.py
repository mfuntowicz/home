#!/usr/bin/env python3
"""Measure warm DNS hits under delayed misses, a concurrency ramp or an AI command.

By default launch an isolated loopback dnsd and upstream simulator. For --dnsd,
choose --zone with a wildcard IN A answer on that resolver; no server is started.
"""

from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager, suppress
from datetime import datetime, timezone
from itertools import count, cycle
from pathlib import Path
from time import monotonic_ns, sleep
from types import SimpleNamespace
import argparse
import errno
import json
import math
import os
import platform
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading

import resolver_bench as dns


LOOPBACK = "127.0.0.1"
LOCAL_PENDING = 16  # server.Config.coalescer.max_pending
RAW_LIMIT = 256  # first rows per traffic class per phase; no cap on summary counts
NS = 1_000_000_000
THRESHOLD_NS = 100_000


def utc():
    return datetime.now(timezone.utc).isoformat()


def hit_names(seed, zone):
    return tuple(f"hit-{seed:016x}-{i}.{zone}" for i in range(8))


def miss_names(seed, zone):
    return (f"miss-{seed:016x}-{i}.{zone}" for i in count())


def question(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0" + dns.IN_A


class Samples:
    def __init__(self):
        self.latencies = []
        self.errors = Counter()
        self.rcodes = Counter()
        self.rows = []

    def record(self, name, xid, offset, latency, rcode, answers, error):
        if rcode is not None:
            self.rcodes[rcode] += 1
        if error is None:
            self.latencies.append(latency)
        else:
            self.errors[error] += 1
        if len(self.rows) < RAW_LIMIT:
            self.rows.append(dict(qname=name, xid=xid, offset_ns=offset, latency_ns=latency,
                                  attempts=1, timeout=error == "timeout", error=error,
                                  rcode=rcode, answers=answers))

    def merge(self, other):
        self.latencies.extend(other.latencies)
        self.errors.update(other.errors)
        self.rcodes.update(other.rcodes)

    def statistics(self, elapsed_ns):
        values = self.latencies
        values.sort()
        n = len(values)
        failures = sum(self.errors.values())
        stats = dict(samples=n + failures, attempts=n + failures, successes=n, failures=failures,
                     timeouts=self.errors["timeout"], errors=self.errors, rcodes=self.rcodes,
                     qps=n * NS / elapsed_ns if elapsed_ns else None,
                     min_ns=values[0] if n else None, max_ns=values[-1] if n else None)
        for p in (50, 95, 99):
            stats[f"p{p}_ns"] = values[(n * p - 1) // 100] if n else None
        return stats


def validate(name, rcode, answers, expected, controlled_ip):
    if rcode != "NOERROR":
        return rcode
    if name in expected:
        return None if answers == expected[name] else "changed_answer"
    if controlled_ip is not None:
        if answers != [(name, "A", controlled_ip(name))]:
            return "unexpected_answer"
    elif dns.classify(name, rcode, answers) != "address":
        return "expected_address"
    return None


def window(args, endpoint, raw, phase, expected, hit_count, miss_count, seconds, controlled_ip):
    """One connected UDP socket per outstanding query, with a single common issue window.

    Send the initial misses first. Drain anything already sent after the deadline;
    their successes AND the time spent waiting for them belong in measured QPS.
    """
    names = hit_names(args.seed, args.zone)
    questions = {name: question(name) for name in names}
    streams = {"hit": cycle(names), "miss": miss_names(args.seed, args.zone)}
    samples = {"hit": Samples(), "miss": Samples()}
    timeout_ns = args.timeout_ms * 1_000_000
    pending = OrderedDict()  # common timeout => issuance order is deadline order
    sockets = set()

    def connect():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sockets.add(sock)
        sock.connect(endpoint)
        sock.setblocking(False)
        return sock

    def issue(sock, kind):
        name = next(streams[kind])
        xid = secrets.randbits(16)
        packet = dns.HEADER.pack(xid, 0x0100, 1, 0, 0, 0) + (questions.get(name) or question(name))
        sent = monotonic_ns()
        try:
            sock.send(packet)
        except OSError as exc:
            samples[kind].record(name, xid, sent - start, monotonic_ns() - sent, None, [],
                                 errno.errorcode.get(exc.errno, "send_error"))
            return  # the lane cannot issue load; never silently retry a send
        pending[sock] = (sent, kind, name, xid)

    try:
        lanes = [(connect(), "miss") for _ in range(miss_count)]
        lanes.extend((connect(), "hit") for _ in range(hit_count))
        started_utc = utc()
        start = monotonic_ns()
        deadline = start + int(seconds * NS)
        for sock, kind in lanes:
            issue(sock, kind)
        while pending:
            oldest = next(iter(pending))
            remaining = pending[oldest][0] + timeout_ns - monotonic_ns()
            # A continuously readable hit stream must not starve miss deadlines.
            ready = select.select(pending, (), (), remaining / NS)[0] if remaining > 0 else ()
            for sock in ready or (oldest,):
                sent, kind, name, xid = pending.pop(sock)
                rcode, answers, error = None, [], None
                try:
                    if not ready:
                        raise TimeoutError
                    response = sock.recv(65535)
                    finished = monotonic_ns()
                    if finished - sent > timeout_ns:
                        raise TimeoutError
                    rcode, answers = dns.parse_response(response, xid, name)
                    error = validate(name, rcode, answers, expected, controlled_ip)
                    if phase == "warmup" and error is None:
                        expected[name] = answers
                except TimeoutError:
                    finished, error = monotonic_ns(), "timeout"
                except OSError as exc:
                    finished, error = monotonic_ns(), errno.errorcode.get(exc.errno, "socket_error")
                except ValueError as exc:
                    error = str(exc)
                samples[kind].record(name, xid, sent - start, finished - sent, rcode, answers, error)
                if monotonic_ns() < deadline:
                    if error:
                        # A late datagram must not be attributed to the next query.
                        sockets.remove(sock)
                        sock.close()
                        sock = connect()
                    issue(sock, kind)
        elapsed = monotonic_ns() - start
    finally:
        for sock in sockets:
            sock.close()

    report = dict(phase=phase, measurement_started_utc=started_utc, start_monotonic_ns=start, elapsed_ns=elapsed,
                  issue_window_ns=deadline - start, hit_concurrency=hit_count, miss_concurrency=miss_count)
    for kind, group in samples.items():
        report[kind] = group.statistics(elapsed)
        for row in group.rows:
            row.update(phase=phase, category=kind, transport="udp", qtype="A", qclass="IN")
            raw.write(json.dumps(row, separators=(",", ":")) + "\n")
    raw.flush()
    report["qps"] = (report["hit"]["successes"] + report["miss"]["successes"]) * NS / elapsed
    return report, samples["hit"]


def saturation(levels):
    """No extrapolation: require 5% more throughput and p99 <= 4x the baseline."""
    baseline = levels[0]["hit"]["p99_ns"]
    limit = 4 * baseline if baseline is not None else None
    best = limited = reason = None
    for level in levels:
        hit = level["hit"]
        if hit["failures"] or not hit["successes"]:
            rejection = "failed_requests"
        elif limit is None or hit["p99_ns"] > limit:
            rejection = "p99_limit"
        elif best and hit["qps"] < best["hit"]["qps"] * 1.05:
            rejection = "qps_plateau"
        else:
            best, limited, reason = level, None, None
            continue
        if limited is None:
            limited, reason = level["hit_concurrency"], rejection
    return dict(min_qps_gain=0.05, p99_limit_ns=limit,
                last_improving_level=best["hit_concurrency"] if best else None,
                qps=best["hit"]["qps"] if best else None,
                observed=limited is not None if best else None,
                first_limited_level=limited, reason=reason)


def tail(stream):
    stream.seek(max(0, stream.seek(0, os.SEEK_END) - 4096))
    return stream.read().decode("utf-8", errors="replace")


@contextmanager
def ai_workload(args, summary):
    if args.mode != "ai-concurrent":
        yield
        return
    if args.ai_ready_file and args.ai_ready_file.exists():
        raise ValueError("--ai-ready-file must not already exist")
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err, ThreadPoolExecutor(1) as pool:
        info = summary["ai"] = dict(command=args.ai_command, started_utc=utc(), timed_out=False,
                                    start_monotonic_ns=monotonic_ns(), overlap_ns=0, active_full_window=False)
        proc = subprocess.Popen(args.ai_command, shell=True, start_new_session=True, stdout=out, stderr=err)
        info["pid"] = proc.pid

        def expire():
            if proc.returncode is None:
                with suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                    info["timed_out"] = True

        def watch():
            # A blocking wait timestamps exit even during the DNS window. A
            # timed Popen.wait polls, which overstates overlap on short runs.
            proc.wait()
            info.update(ended_utc=utc(), end_monotonic_ns=monotonic_ns(), exit_code=proc.returncode)

        future = pool.submit(watch)
        timeout = threading.Timer(args.ai_timeout_s, expire)
        timeout.start()
        try:
            if args.ai_ready_file:
                until = monotonic_ns() + int(args.ready_timeout_s * NS)
                while not args.ai_ready_file.exists() and not future.done():
                    if monotonic_ns() >= until:
                        raise TimeoutError("AI readiness file did not appear")
                    wait([future], timeout=0.01)
            else:
                wait([future], timeout=args.ai_warmup_s)
            if future.done():
                raise RuntimeError("AI command exited before the measurement window")
            yield
        finally:
            future.result()
            timeout.cancel()
            timeout.join()
            info.update(stdout_tail=tail(out), stderr_tail=tail(err),
                        elapsed_ns=info["end_monotonic_ns"] - info["start_monotonic_ns"])
        start = summary["start_monotonic_ns"]
        duration = summary["issue_window_ns"]
        info["overlap_ns"] = max(0, min(duration, info["end_monotonic_ns"] - start))
        info["active_full_window"] = info["overlap_ns"] == duration


def run_load(args, endpoint, summary, raw):
    controlled_ip = None
    if not args.dnsd:
        from upstream_sim import answer_ip
        controlled_ip = lambda name: answer_ip(name, args.seed)
    expected = {}
    warmup, _ = window(args, endpoint, raw, "warmup", expected, len(hit_names(args.seed, args.zone)),
                       0, 0, controlled_ip)
    summary["warmup"] = warmup["hit"]
    if warmup["hit"]["failures"]:
        raise RuntimeError("warmup failed: expected a valid A answer for each name in --zone")
    if args.mode == "sustained":
        levels = summary["levels"] = []
        hits = Samples()
        for concurrency in args.levels:
            level, samples = window(args, endpoint, raw, f"level-{concurrency}", expected,
                                    concurrency, 0, args.step_seconds, controlled_ip)
            levels.append(level)
            hits.merge(samples)
        elapsed = sum(level["elapsed_ns"] for level in levels)
        summary.update(hit=hits.statistics(elapsed), miss=Samples().statistics(elapsed),
                       elapsed_ns=elapsed, saturation=saturation(levels))
        summary["qps"] = summary["hit"]["qps"]
    else:
        with ai_workload(args, summary):
            report, _ = window(args, endpoint, raw, "measurement", expected, args.hit_concurrency,
                               args.miss_concurrency, args.duration_s, controlled_ip)
            summary.update(report)


def load_json(path):
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object in {path}")
    return value


def collect(summary, key, path):
    try:
        summary[key] = load_json(path)
    except (OSError, ValueError) as exc:
        summary["blocked"].append(f"cannot read {key}: {exc}")


def launch(stack, argv, summary, name):
    log = stack.enter_context(tempfile.TemporaryFile())
    proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT)
    info = summary[name] = dict(pid=proc.pid, command=list(map(str, argv)))

    def stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        info.update(exit_code=proc.returncode, log_tail=tail(log))
        if proc.returncode:
            summary["blocked"].append(f"{name} exited with code {proc.returncode}: {info['log_tail']}")

    stack.callback(stop)
    return proc


def simulator_ready(proc, path, timeout):
    until = monotonic_ns() + int(timeout * NS)
    while monotonic_ns() < until:
        if proc.poll() is not None:
            raise RuntimeError("upstream simulator exited before readiness")
        try:
            ready = load_json(path)
        except (FileNotFoundError, json.JSONDecodeError):
            sleep(0.01)
            continue
        port = ready.get("port")
        if ready.get("host") != LOOPBACK or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("invalid loopback endpoint in simulator readiness file")
        return port
    raise TimeoutError("upstream simulator did not become ready")


def dnsd_ready(proc, endpoint, name, timeout, summary):
    until = monotonic_ns() + int(timeout * NS)
    probe = summary["readiness"] = dict(attempts=0, errors=Counter())
    while proc.poll() is None:
        remaining = until - monotonic_ns()
        if remaining <= 0:
            raise TimeoutError("dnsd did not answer the local readiness record")
        options = SimpleNamespace(timeout_ms=min(100, max(1, remaining // 1_000_000)), retries=0)
        row = dns.query(endpoint, "udp", name, options)
        probe["attempts"] += 1
        if row["rcode"] == "NOERROR" and row["answers"] == [(name, "A", "192.0.2.1")]:
            return
        probe["errors"][row["error"] or row["rcode"]] += 1
        sleep(0.01)
    raise RuntimeError("dnsd exited before readiness")


@contextmanager
def reserved_listener():
    # dnsd needs the same port for both transports. Hold both until immediately
    # before exec; the child owns the final bind and any failure is reported.
    for _ in range(16):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((LOOPBACK, 0))
            endpoint = tcp.getsockname()
            try:
                udp.bind(endpoint)
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
                continue
            yield endpoint
            return
    raise RuntimeError("could not reserve a shared UDP/TCP loopback port")


def config(args, port, upstream_port, probe):
    route = dict(view="bench", destination="sim")
    timeout = args.upstream_latency_ms + 1000
    return dict(listeners=[dict(id=1, address=LOOPBACK, port=port)],
                views=[dict(name="bench", trusted=["127.0.0.1/32"])],
                destinations=[dict(name="sim", address=LOOPBACK, port=upstream_port, enforce_views=True)],
                routes=[dict(route, prefix="127.0.0.1/32", suffix=args.zone)], allow=[route],
                local_records=[dict(name=probe, type="A", value="192.0.2.1")],
                enrichment_enabled=False,
                limits=dict(max_pending_per_peer=LOCAL_PENDING, upstream_timeout_ms=timeout,
                            max_total_lifetime_ms=timeout, max_sends_per_endpoint=1, max_total_sends=1))


@contextmanager
def target(args, summary):
    if args.dnsd:
        try:
            yield args.dnsd
        finally:
            if args.server_latency_report:
                collect(summary, "server_latency", args.server_latency_report)
        return
    with tempfile.TemporaryDirectory(prefix="dns-load-") as temp:
        root = Path(temp)
        ready, stats = root / "ready.json", root / "stats.json"
        cfg, latency = root / "config.json", root / "latency.json"
        duration = args.step_seconds * len(args.levels) if args.mode == "sustained" else args.duration_s
        warmup = (args.ready_timeout_s if args.ai_ready_file else args.ai_warmup_s) if args.mode == "ai-concurrent" else 0
        # Keep the entire run clear of dnsd's final-10%-of-TTL prefetch window.
        ttl = max(30, math.ceil((duration + warmup + 5) * 1.25))
        try:
            with ExitStack() as stack:
                sim = launch(stack, [sys.executable, "-B", args.upstream_sim, "--listen", f"{LOOPBACK}:0",
                                     "--latency-ms", str(args.upstream_latency_ms), "--ttl", str(ttl),
                                     "--seed", str(args.seed), "--ready-file", ready, "--stats-file", stats],
                             summary, "simulator")
                port = simulator_ready(sim, ready, args.ready_timeout_s)
                probe = f"ready.{args.zone}"
                with reserved_listener() as endpoint:
                    cfg.write_text(json.dumps(config(args, endpoint[1], port, probe)), encoding="utf-8")
                server = launch(stack, [args.dnsd_bin, "serve", "--config", cfg, "--listen", "1",
                                        "--latency-report", latency], summary, "server")
                dnsd_ready(server, endpoint, probe, args.ready_timeout_s, summary)
                yield endpoint
        finally:
            if "server" in summary:
                collect(summary, "server_latency", latency)
            if "simulator" in summary:
                collect(summary, "upstream_stats", stats)


def verdicts(summary):
    blocked = summary["blocked"]
    hit = summary["hit"]
    server = summary["server_latency"]
    cached = server.get("cached_total") if server else None
    server_ok = client_ok = verified = None
    if not hit["successes"]:
        blocked.append("no successful measured hit probes")
    else:
        client_ok = not hit["failures"] and hit["max_ns"] < THRESHOLD_NS
    if hit["failures"]:
        blocked.append("hit probes had errors, timeouts or unexpected answers")
    if not isinstance(cached, dict) or type(cached.get("count")) is not int:
        blocked.append("server cached_total unavailable; supply --server-latency-report for an existing endpoint")
    elif cached["count"] <= 0:
        verified = False
        blocked.append("server recorded no cached responses")
    elif hit["successes"]:
        verified = not hit["failures"]
        if type(cached.get("max_ns")) is not int or cached["max_ns"] < 0:
            blocked.append("server cached_total.max_ns unavailable")
        elif verified:
            server_ok = cached["max_ns"] < THRESHOLD_NS
    if server:
        # Older reports lack delivery counters. Never interpret a recorded
        # drop or an unresolved send as a fast server response.
        for field in ("output_drops", "pending_udp_replies"):
            count = server.get(field, 0)
            if type(count) is not int or count != 0:
                blocked.append(f"server {field} is not zero")
                verified, server_ok = False, None
    miss = summary["miss"]
    if summary["mode"] != "sustained":
        if not miss["successes"]:
            blocked.append("no successful measured misses")
            server_ok = client_ok = None
        elif miss["failures"]:
            blocked.append("miss load had errors or timeouts")
    stats = summary["upstream_stats"]
    if stats is not None and hit["successes"]:
        counts = stats["qnames"]
        warm_names = hit_names(summary["options"]["seed"], summary["options"]["zone"])
        if any(counts.get(name) != 1 for name in warm_names):
            blocked.append("upstream did not receive exactly one query per warmed name")
            verified, server_ok = False, None
        if stats["counters"]["received"] < len(warm_names) + miss["successes"]:
            blocked.append("upstream counters do not substantiate the measured miss load")
            server_ok = client_ok = None
    if summary["mode"] == "ai-concurrent":
        ai = summary.get("ai")
        if not ai or not ai["active_full_window"]:
            blocked.append("AI command did not cover the DNS issue window")
            server_ok = client_ok = None
        if ai and (ai["timed_out"] or ai.get("exit_code") != 0):
            blocked.append("AI command timed out or failed")
            server_ok = client_ok = None
    return dict(cache_hit_verified=verified, threshold_metric="max_ns", threshold_ns=THRESHOLD_NS,
                server_cache_hit_under_100us=server_ok, client_cache_hit_under_100us=client_ok)


def seconds(value):
    number = float(value)
    if not 0 < number <= 86400:
        raise argparse.ArgumentTypeError("expected positive seconds up to 86400")
    return number


def levels(value):
    result = [dns.bounded(1, 256)(n) for n in value.split(",")]
    if result != sorted(set(result)):
        raise argparse.ArgumentTypeError("levels must be strictly increasing")
    return result


def endpoint(value):
    host, _, port = value.partition(":")
    if not host or not port:
        raise argparse.ArgumentTypeError("expected host:port")
    try:
        return socket.gethostbyname(host), dns.bounded(1, 65535)(port)
    except socket.gaierror as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def zone(value):
    value = value.lower().removesuffix(".")
    if len(value) > 200 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                   for label in value.split(".")):
        raise argparse.ArgumentTypeError("expected a DNS suffix of at most 200 ASCII characters")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("cache-hit-isolation", "sustained", "ai-concurrent"),
                        default="cache-hit-isolation")
    parser.add_argument("--output", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--dnsd", type=endpoint, metavar="HOST:PORT", help="existing IPv4 DNS endpoint")
    parser.add_argument("--server-latency-report", type=Path, help="existing dnsd report for --dnsd")
    parser.add_argument("--dnsd-bin", type=Path, default=Path("zig-out/bin/dnsd"))
    parser.add_argument("--upstream-sim", type=Path, default=Path(__file__).with_name("upstream_sim.py"))
    parser.add_argument("--upstream-latency-ms", type=dns.bounded(0, 59000), default=500)
    parser.add_argument("--ready-timeout-s", type=seconds, default=10)
    parser.add_argument("--timeout-ms", type=dns.bounded(1, 120000), help="client timeout; no retries")
    parser.add_argument("--seed", type=dns.bounded(0, 2**64 - 1), default=73)
    parser.add_argument("--zone", type=zone, default="dnsbench.test")
    parser.add_argument("--hit-concurrency", type=dns.bounded(1, 256), default=8)
    parser.add_argument("--miss-concurrency", type=dns.bounded(1, 256), default=LOCAL_PENDING,
                        help="simultaneous unique misses (default and controlled dnsd limit: 16)")
    parser.add_argument("--duration-s", type=seconds, default=10)
    parser.add_argument("--levels", type=levels, default="1,2,4,8,16,32,64")
    parser.add_argument("--step-seconds", type=seconds, default=3)
    parser.add_argument("--ai-command", help="foreground shell command for ai-concurrent")
    parser.add_argument("--ai-warmup-s", type=float, default=1)
    parser.add_argument("--ai-timeout-s", type=seconds, default=300)
    parser.add_argument("--ai-ready-file", type=Path, help="wait for command to create this file instead of warmup")
    args = parser.parse_args()
    if args.mode == "ai-concurrent" and not (args.ai_command or "").strip():
        parser.error("--mode ai-concurrent requires --ai-command")
    if not 0 <= args.ai_warmup_s <= 86400:
        parser.error("--ai-warmup-s must be between 0 and 86400")
    if args.server_latency_report and not args.dnsd:
        parser.error("--server-latency-report requires --dnsd")
    if not args.dnsd and args.miss_concurrency > LOCAL_PENDING:
        parser.error("controlled dnsd has only 16 pending lookup slots; lower --miss-concurrency or use --dnsd")
    if args.timeout_ms is None:
        args.timeout_ms = 2000 if args.dnsd else max(2000, args.upstream_latency_ms + 1500)
    if args.output.exists():
        parser.error("output directory already exists")
    args.output.mkdir(mode=0o700, parents=True)
    summary = dict(schema_version=1, mode=args.mode, started_utc=utc(), command=[sys.executable, *sys.argv],
                   host=platform.node(), kernel=platform.release(), machine=platform.machine(),
                   python=platform.python_version(), cpu_count=os.cpu_count(), options=vars(args),
                   controlled=not args.dnsd, raw_limit_per_class_per_phase=RAW_LIMIT,
                   upstream_latency_ms=None if args.dnsd else args.upstream_latency_ms,
                   hit=Samples().statistics(0), miss=Samples().statistics(0), qps=None,
                   server_latency=None, upstream_stats=None, blocked=[])
    with (args.output / "raw.jsonl").open("x", encoding="utf-8") as raw:
        try:
            with target(args, summary) as address:
                summary["endpoint"] = "%s:%d" % address
                run_load(args, address, summary, raw)
        except (OSError, ValueError, RuntimeError) as exc:
            summary["blocked"].append(str(exc))
    summary.update(verdicts(summary), ended_utc=utc())
    status = "complete" if not summary["blocked"] else "partial" if summary["hit"]["successes"] else "unavailable"
    summary["status"] = status
    path = args.output / "summary.json"
    path.write_text(json.dumps(summary, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"{status} ({args.mode}): {path}")
    for reason in summary["blocked"]:
        print(f"BLOCKED: {reason}", file=sys.stderr)
    return int(status == "unavailable")


if __name__ == "__main__":
    sys.exit(main())

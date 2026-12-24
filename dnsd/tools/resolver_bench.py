#!/usr/bin/env python3
"""Compare two explicitly selected DNS endpoints. See docs/resolver-bench.md."""

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path
from time import monotonic_ns
import argparse
import errno
import json
import random
import secrets
import socket
import struct
import sys


RESOLVERS = ("pihole", "dnsd")
FIXTURES = {
    "popular": ("google.com", "cloudflare.com", "example.org", "github.com", "wikipedia.org",
                "mozilla.org", "apple.com", "bbc.com"),
    "sinkhole": ("doubleclick.net", "googlesyndication.com", "adservice.google.com", "facebook.net",
                 "googleads.g.doubleclick.net", "pagead2.googlesyndication.com"),
    "nxdomain": ("dnsbench.invalid", "missing.dnsbench.invalid", "dnsbench-missing.iana.org",
                 "dnsbench-missing.wikipedia.org"),
    "unique_a": ("github.io", "wordpress.com"),
    "unique_nx": ("iana.org", "wikipedia.org"),
}
EXPECTED = {"popular": "address", "unique_a": "address", "unique_nx": "NXDOMAIN", "nxdomain": "NXDOMAIN"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
SUCCESS = ("NOERROR", "NXDOMAIN")
HEADER = struct.Struct("!6H")
RR = struct.Struct("!HHIH")
IN_A = b"\x00\x01\x00\x01"


def read_name(packet, pos):
    labels = []
    end = None
    size = 1  # root label
    jumps = 0
    while pos < len(packet):
        n = packet[pos]
        if n == 0:
            return b".".join(labels).decode("ascii").lower(), end or pos + 1
        if n >= 192 and pos + 1 < len(packet):
            target = ((n & 63) << 8) | packet[pos + 1]
            jumps += 1
            if not HEADER.size <= target < pos or jumps > 128:
                raise ValueError("bad_pointer")
            end = end or pos + 2
            pos = target
            continue
        size += n + 1
        if n > 63 or size > 255 or pos + 1 + n > len(packet):
            raise ValueError("bad_label")
        label = packet[pos + 1:pos + 1 + n]
        if b"." in label or not label.isascii():
            raise ValueError("invalid_hostname")
        labels.append(label)
        pos += n + 1
    raise ValueError("short_name")


def parse_response(packet, xid, qname):
    if len(packet) < HEADER.size:
        raise ValueError("short_header")
    ident, flags, qd, an, ns, ar = HEADER.unpack_from(packet)
    if ident != xid:
        raise ValueError("id_mismatch")
    if flags & 0xf800 != 0x8000 or qd != 1:
        raise ValueError("invalid_response")
    if flags & 0x0200:
        raise ValueError("truncated")
    name, pos = read_name(packet, HEADER.size)
    if name != qname or packet[pos:pos + 4] != IN_A:
        raise ValueError("question_mismatch")
    pos += 4
    rcode = flags & 15
    answers = set()
    for i in range(an + ns + ar):
        owner, pos = read_name(packet, pos)
        if pos + RR.size > len(packet):
            raise ValueError("short_rr")
        kind, cls, ttl, length = RR.unpack_from(packet, pos)
        pos += RR.size
        end = pos + length
        if end > len(packet):
            raise ValueError("short_rdata")
        if i < an:
            if cls != 1:
                raise ValueError("wrong_rrclass")
            if kind == 1 and length == 4:
                answers.add((owner, "A", socket.inet_ntoa(packet[pos:end])))
            elif kind in (5, 39):
                alias, consumed = read_name(packet, pos)
                if consumed != end:
                    raise ValueError("bad_alias")
                answers.add((owner, "CNAME" if kind == 5 else "DNAME", alias))
            else:
                raise ValueError("unexpected_answer")
        elif i >= an + ns and kind == 41:  # OPT extended RCODE
            rcode |= (ttl >> 24) << 4
        pos = end
    if pos != len(packet):
        raise ValueError("trailing_data")
    return RCODES.get(rcode, f"RCODE{rcode}"), sorted(answers)


def classify(qname, rcode, answers):
    if rcode != "NOERROR":
        return rcode
    aliases = {owner: value for owner, kind, value in answers if kind == "CNAME"}
    target = qname
    for _ in range(len(aliases) + 1):
        if target not in aliases:
            break
        target = aliases[target]
    else:
        raise ValueError("alias_loop")
    addresses = {value for owner, kind, value in answers if kind == "A" and owner == target}
    if not addresses:
        return "CNAME" if target != qname else "NODATA"
    if addresses == {"0.0.0.0"}:
        return "0.0.0.0"
    if all(ip.startswith("127.") for ip in addresses):
        return "loopback"
    return "address"


def set_remaining(sock, deadline):
    remaining = deadline - monotonic_ns()
    if remaining <= 0:
        raise TimeoutError
    sock.settimeout(remaining / 1e9)


def read_exact(sock, length, deadline):
    data = bytearray(length)
    rest = memoryview(data)
    while rest:
        set_remaining(sock, deadline)
        count = sock.recv_into(rest)
        if count == 0:
            raise ValueError("short_tcp_frame")
        rest = rest[count:]
    return data


def exchange(endpoint, transport, packet, deadline):
    tcp = transport == "tcp"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        set_remaining(sock, deadline)
        sock.connect(endpoint)  # also pins the UDP peer
        set_remaining(sock, deadline)
        if tcp:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            length = int.from_bytes(read_exact(sock, 2, deadline), "big")
            return read_exact(sock, length, deadline)
        sock.send(packet)
        set_remaining(sock, deadline)
        return sock.recv(65535)


def query(endpoint, transport, qname, options):
    labels = (label.encode("ascii") for label in qname.split("."))
    question = b"".join(bytes([len(label)]) + label for label in labels) + b"\0" + IN_A
    errors = []
    started = monotonic_ns()
    for attempt in range(1, options.retries + 2):
        xid = secrets.randbits(16)
        packet = HEADER.pack(xid, 0x0100, 1, 0, 0, 0) + question
        deadline = monotonic_ns() + options.timeout_ms * 1_000_000
        try:
            response = exchange(endpoint, transport, packet, deadline)
            finished = monotonic_ns()
            if finished > deadline:
                raise TimeoutError
            rcode, answers = parse_response(response, xid, qname)
            outcome = classify(qname, rcode, answers)
            error = None
            break
        except TimeoutError:
            errors.append("timeout")
        except OSError as exc:
            errors.append(errno.errorcode.get(exc.errno, "socket_error"))
        except ValueError as exc:
            errors.append(str(exc))
    else:
        finished = monotonic_ns()
        error, rcode, answers, outcome = errors[-1], None, [], "error"
    return dict(latency_ns=finished - started, attempts=attempt, attempt_errors=errors,
                timeout="timeout" in errors, error=error, rcode=rcode, answers=answers, outcome=outcome)


def schedule(options, transport, phase):
    # Separate streams keep the schedule unchanged if a target is unavailable.
    rng = random.Random(f"{options.seed}:{transport}:{phase}")
    nonce = rng.getrandbits(64)
    rounds = options.rounds if transport == "udp" else options.tcp_rounds
    groups = list(FIXTURES.items()) if phase != "probe" else [("probe", ("example.org",))]
    rng.shuffle(groups)
    jobs = []
    for category, pool in groups:
        names = list(pool)
        n = len(pool) if phase in ("probe", "warmup") else rounds
        # Within each category each resolver goes first equally often (±1).
        first = rng.randrange(2)
        orders = [(i + first) % 2 for i in range(n)]
        rng.shuffle(orders)
        for i, reverse in enumerate(orders):
            if i % len(names) == 0:
                rng.shuffle(names)
            qname = names[i % len(names)]
            pair_id = f"{transport}-{phase}-{len(jobs)}"
            state = "repeat" if phase not in ("probe", "warmup") else phase
            if category.startswith("unique_"):
                qname = f"b{nonce:016x}-{pair_id}.{qname}"
                state = "unique"
            jobs.append((reverse, dict(pair_id=pair_id, phase=phase, transport=transport,
                                       category=category, iteration=i + 1, cache_state=state,
                                       qname=qname, qtype="A", qclass="IN")))
    if phase in ("mixed", "concurrent"):
        rng.shuffle(jobs)
    return jobs


def compare(pair):
    if len(pair) != 2:
        return "unpaired"
    left, right = pair["pihole"], pair["dnsd"]
    if left["error"] or right["error"]:
        return "unanswered"
    if left["rcode"] != right["rcode"] or left["outcome"] != right["outcome"]:
        return "different_outcome"
    if left["rcode"] not in SUCCESS:
        return "dns_error"
    return "same_answers" if left["answers"] == right["answers"] else "different_rrset"


def statistics(rows):
    latencies = sorted(r["latency_ns"] for r in rows if r["rcode"] in SUCCESS)
    n = len(latencies)
    failures = len(rows) - n
    stats = dict(samples=len(rows), failures=failures, failure_rate=failures / len(rows),
                 retries=sum(r["attempts"] - 1 for r in rows),
                 timeouts=sum(r["attempt_errors"].count("timeout") for r in rows),
                 errors=Counter(r["error"] for r in rows if r["error"]),
                 rcodes=Counter(r["rcode"] for r in rows if r["rcode"]),
                 outcomes=Counter(r["outcome"] for r in rows),
                 unexpected_answers=sum(r["rcode"] in SUCCESS and r["category"] in EXPECTED
                                        and r["outcome"] != EXPECTED[r["category"]] for r in rows),
                 mean_ns=sum(latencies) / n if n else None)
    for p in (50, 95, 99):
        stats[f"p{p}_ns"] = latencies[(n * p - 1) // 100] if n else None
    return stats


def summarize(pairs):
    result = {name: statistics([pair[name] for pair in pairs]) for name in pairs[0]}
    result["comparisons"] = Counter(compare(pair) for pair in pairs)
    result["outcome_pairs"] = Counter(
        f"{pair['pihole']['outcome']} | {pair['dnsd']['outcome']}" for pair in pairs if len(pair) == 2)
    return result


def run_phase(options, targets, transport, phase, raw):
    jobs = schedule(options, transport, phase)

    def run_pair(job):
        reverse, fields = job
        pair = {}
        for name in (reversed(targets) if reverse else targets):
            row = dict(fields, resolver=name, order=len(pair) + 1, offset_ns=monotonic_ns() - start)
            row.update(query(targets[name], transport, fields["qname"], options))
            pair[name] = row
        return pair

    start = monotonic_ns()
    if phase == "concurrent":
        with ThreadPoolExecutor(max_workers=options.concurrency) as pool:
            pairs = list(pool.map(run_pair, jobs))
    else:
        pairs = [run_pair(job) for job in jobs]
    elapsed = monotonic_ns() - start
    groups = defaultdict(list)
    sinks = defaultdict(lambda: defaultdict(Counter))
    for pair in pairs:
        category = next(iter(pair.values()))["category"]
        groups[category].append(pair)
        for name, row in pair.items():
            raw.write(json.dumps(row, separators=(",", ":")) + "\n")
            if category == "sinkhole":
                sinks[row["qname"]][name][row["outcome"]] += 1
    raw.flush()
    if phase == "probe":
        return pairs[0]
    return dict(elapsed_ns=elapsed, qps=len(pairs) * len(targets) * 1e9 / elapsed,
                overall=summarize(pairs), categories={k: summarize(v) for k, v in groups.items()},
                sinkhole_outcomes=sinks)


def endpoint(value):
    host, sep, port = value.partition(":")
    if not sep or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError("expected IPv4:port")
    return str(IPv4Address(host)), int(port)


def bounded(low, high):
    def parse(value):
        number = int(value)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"must be in [{low}, {high}]")
        return number
    return parse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in RESOLVERS:
        parser.add_argument("--" + name, type=endpoint, metavar="IPv4:port", required=True)
    parser.add_argument("--output", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--seed", type=bounded(0, 2**64 - 1), default=0x5EEDD05)
    parser.add_argument("--rounds", type=bounded(1, 64), default=8, help="UDP samples per category per stage")
    parser.add_argument("--tcp-rounds", type=bounded(1, 8), default=2)
    parser.add_argument("--timeout-ms", type=bounded(10, 3000), default=1000)
    parser.add_argument("--retries", type=bounded(0, 2), default=0)
    parser.add_argument("--concurrency", type=bounded(1, 8), default=1,
                        help="2–8 adds a mixed UDP stage with this many pair workers")
    args = parser.parse_args()
    if args.pihole == args.dnsd:
        parser.error("select two different endpoints")
    if args.output.exists():
        parser.error("output directory already exists")
    args.output.mkdir(mode=0o700, parents=True)
    targets = {name: getattr(args, name) for name in RESOLVERS}
    local = sum(IPv4Address(host).is_loopback for host, port in targets.values())
    summary = dict(mode=("network", "mixed_endpoints", "loopback")[local],
                   started_utc=datetime.now(timezone.utc).isoformat(), python=sys.version.split()[0],
                   options={k: v for k, v in vars(args).items() if k != "output"})
    available = 0
    with (args.output / "raw.jsonl").open("x", encoding="utf-8") as raw:
        for transport in ("udp", "tcp"):
            probe = run_phase(args, targets, transport, "probe", raw)
            report = summary[transport] = {"probe": probe}
            active = {k: v for k, v in targets.items() if probe[k]["rcode"] in SUCCESS}
            available += len(active)
            if active:
                for phase in ("warmup", "series", "mixed"):
                    report[phase] = run_phase(args, active, transport, phase, raw)
                if transport == "udp" and args.concurrency > 1:
                    report["concurrent"] = run_phase(args, active, transport, "concurrent", raw)
    status = "complete" if available == 4 else "partial" if available else "unavailable"
    summary["status"] = status
    path = args.output / "summary.json"
    path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"{status} ({summary['mode']}): {path}")
    return 0 if status == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())

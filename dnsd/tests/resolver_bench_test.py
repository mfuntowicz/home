#!/usr/bin/env python3
"""Exercise the DNS comparison over loopback only, including distinct sink policies."""

from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools/resolver_bench.py"
ADS = {"doubleclick.net", "googlesyndication.com", "adservice.google.com", "facebook.net",
       "googleads.g.doubleclick.net", "pagead2.googlesyndication.com"}
CATEGORIES = {"sinkhole", "popular", "nxdomain", "unique_a", "unique_nx"}


def response(request, sink):
    labels = []
    pos = 12
    while request[pos]:
        length = request[pos]
        labels.append(request[pos + 1:pos + 1 + length].decode("ascii"))
        pos += 1 + length
    name = ".".join(labels)
    if request[2:12] != struct.pack("!5H", 0x0100, 1, 0, 0, 0) or request[pos:] != b"\0\0\1\0\1":
        raise ValueError("expected a recursive IN A request")
    records = []
    flags = 0x8180
    if (name.endswith((".invalid", ".iana.org", ".wikipedia.org"))
            or (name in ADS and not sink)):
        flags |= 3
    elif not name.endswith((".example.org", ".example.net")):  # observed NOERROR/NODATA
        # Same RRset, opposite order and different TTLs. Exercise compressed
        # CNAME RDATA and an owner compressed against that RDATA, too.
        owner = 0xc00c
        if name == "google.com":
            records.append(struct.pack("!HHHIH", owner, 5, 1, 60, 6) + b"\x03cdn\xc0\x0c")
            owner = 0xc000 | (len(request) + 12)
        addresses = ["0.0.0.0"] if name in ADS else ["192.0.2.1", "192.0.2.2"]
        for ip in (addresses if sink else reversed(addresses)):
            records.append(struct.pack("!HHHIH", owner, 1, 1, 10 if sink else 20, 4) + socket.inet_aton(ip))
    return (request[:2] + struct.pack("!5H", flags, 1, len(records), 0, 0)
            + request[12:] + b"".join(records))


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        if self.server.socket_type == socket.SOCK_DGRAM:
            data, sock = self.request
            if self.server.drop_first:
                self.server.drop_first = False
                return
            answer = response(data, self.server.sink)
            if self.server.wrong_id:
                answer = bytes([answer[0] ^ 1]) + answer[1:]
            sock.sendto(answer, self.client_address)
        else:
            with self.request.makefile("rb") as stream:
                length = int.from_bytes(stream.read(2), "big")
                answer = response(stream.read(length), self.server.sink)
            frame = len(answer).to_bytes(2, "big") + answer
            self.request.sendall(frame[:1])
            self.request.sendall(frame[1:])


def fixture(stack, sink, wrong_id=False):
    tcp = stack.enter_context(socketserver.TCPServer(("127.0.0.1", 0), Handler))
    udp = stack.enter_context(socketserver.UDPServer(tcp.server_address, Handler))
    for server in (tcp, udp):
        server.sink = sink
        server.drop_first = sink and not wrong_id
        server.wrong_id = wrong_id
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
    return "%s:%d" % tcp.server_address


class LoopbackTest(unittest.TestCase):
    def run_bench(self, partial=False):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            output = root / "result"
            if not partial and "DNS_BENCH_TEST_OUTPUT" in os.environ:
                output = Path(os.environ["DNS_BENCH_TEST_OUTPUT"])
            proc = subprocess.run([
                sys.executable, "-B", TOOL, "--output", output,
                "--pihole", fixture(stack, True, partial), "--dnsd", fixture(stack, False),
                "--seed", "73", "--rounds", "8", "--tcp-rounds", "2", "--timeout-ms", "300",
                "--retries", "1", "--concurrency", "2",
            ], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 1 if partial else 0, proc.stderr)
            rows = [json.loads(line) for line in (output / "raw.jsonl").read_text().splitlines()]
            return rows, json.loads((output / "summary.json").read_text())

    def test_paired_protocol(self):
        rows, summary = self.run_bench()
        self.assertEqual(summary["mode"], "loopback")
        self.assertEqual(summary["status"], "complete")
        probe = summary["udp"]["probe"]["pihole"]
        self.assertEqual((probe["attempts"], probe["timeout"], probe["attempt_errors"]), (2, True, ["timeout"]))
        self.assertEqual(summary["tcp"]["mixed"]["overall"]["pihole"]["samples"], 10)
        self.assertEqual(summary["udp"]["concurrent"]["overall"]["dnsd"]["samples"], 40)
        self.assertGreater(summary["udp"]["concurrent"]["qps"], 0)
        series = summary["udp"]["series"]["categories"]
        self.assertEqual(series["sinkhole"]["outcome_pairs"], {"0.0.0.0 | NXDOMAIN": 8})
        self.assertEqual(series["popular"]["comparisons"], {"same_answers": 8})
        self.assertEqual(series["unique_nx"]["pihole"]["rcodes"], {"NXDOMAIN": 8})
        self.assertEqual(series["unique_a"]["dnsd"]["outcomes"], {"address": 8})
        self.assertEqual(series["nxdomain"]["dnsd"]["failure_rate"], 0)
        self.assertEqual(series["nxdomain"]["dnsd"]["outcomes"], {"NXDOMAIN": 8})
        self.assertTrue(any(["google.com", "CNAME", "cdn.google.com"] in r["answers"] for r in rows))
        warm, unique = set(), set()
        for first, second in zip(rows[::2], rows[1::2], strict=True):
            self.assertEqual({first["resolver"], second["resolver"]}, {"pihole", "dnsd"})
            for key in ("pair_id", "qname", "transport", "category", "cache_state", "iteration", "phase"):
                self.assertEqual(first[key], second[key])
            key = first["transport"], first["qname"]
            if first["cache_state"] == "unique":
                self.assertNotIn(first["qname"], unique)
                unique.add(first["qname"])
            elif first["phase"] == "warmup":
                warm.add(key)
            elif first["phase"] != "probe":
                self.assertEqual(first["cache_state"], "repeat")
                self.assertIn(key, warm)
        mixed = [r for r in rows[::2] if r["phase"] == "mixed" and r["transport"] == "udp"]
        self.assertEqual(Counter(r["category"] for r in mixed), {c: 8 for c in CATEGORIES})
        self.assertEqual(Counter(r["resolver"] for r in mixed), {"dnsd": 20, "pihole": 20})

    def test_invalid_probe_never_becomes_a_measurement(self):
        rows, summary = self.run_bench(partial=True)
        self.assertEqual(summary["status"], "partial")
        udp = [r for r in rows if r["transport"] == "udp" and r["resolver"] == "pihole"]
        self.assertEqual([r["error"] for r in udp], ["id_mismatch"])
        self.assertEqual(summary["udp"]["mixed"]["overall"]["comparisons"], {"unpaired": 40})
        self.assertNotIn("pihole", summary["udp"]["mixed"]["overall"])
        self.assertEqual(summary["tcp"]["mixed"]["overall"]["pihole"]["samples"], 10)


class WireTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(TOOL.parent))
        try:
            import resolver_bench as bench
            cls.bench = bench
        finally:
            sys.path.pop(0)

    def test_dns_errors_and_timeouts_do_not_improve_latency(self):
        def row(rcode, ns, error=None):
            return dict(rcode=rcode, outcome="address", latency_ns=ns, category="popular",
                        attempts=1, attempt_errors=[error] if error else [], error=error)
        stats = self.bench.statistics([row("NOERROR", 2), row("NOERROR", 6),
                                       row("SERVFAIL", 1), row(None, 100, "timeout")])
        self.assertEqual((stats["failure_rate"], stats["timeouts"]), (0.5, 1))
        self.assertEqual((stats["mean_ns"], stats["p50_ns"], stats["p95_ns"], stats["p99_ns"]),
                         (4, 2, 6, 6))

    def test_reject_mismatches_and_malformed_records(self):
        query = struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + b"\x06google\x03com\0\0\1\0\1"
        answer = response(query, False)
        for packet in (query, answer[:-1], answer.replace(b"google", b"googlx"),
                       answer[:24] + b"\0\x1c" + answer[26:], answer[:26] + b"\0\3" + answer[28:],
                       answer[:2] + b"\x83" + answer[3:], answer[:28] + b"\xc0\x1c" + answer[30:]):
            with self.subTest(packet=packet), self.assertRaises(ValueError):
                self.bench.parse_response(packet, 7, "google.com")


if __name__ == "__main__":
    unittest.main()

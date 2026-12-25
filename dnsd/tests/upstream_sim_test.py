#!/usr/bin/env python3
"""Exercise the simulator over real loopback sockets, without an external resolver."""

import json
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools/upstream_sim.py"
sys.path.insert(0, str(TOOL.parent))
try:
    from resolver_bench import read_name
    from upstream_sim import UpstreamSim, answer_ip
finally:
    sys.path.pop(0)


HEADER = struct.Struct("!6H")
RR = struct.Struct("!HHIH")


def query(name, xid=0xCAFE, flags=0x0100):
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    return HEADER.pack(xid, flags, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


def udp(address, packet):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect(address)
        sock.send(packet)
        return sock.recv(65535)


def tcp(address, *packets):
    frames = b"".join(struct.pack("!H", len(p)) + p for p in packets)
    with socket.create_connection(address, timeout=2) as sock, sock.makefile("rb") as stream:
        sock.sendall(frames)
        sock.shutdown(socket.SHUT_WR)
        replies = []
        while prefix := stream.read(2):
            size, = struct.unpack("!H", prefix)
            packet = stream.read(size)
            if len(packet) != size:
                raise AssertionError("truncated TCP response")
            replies.append(packet)
        return replies


class SimulatorTest(unittest.TestCase):
    def test_seeded_answer_retry_and_tcp_parity(self):
        sim = UpstreamSim(latency_ms=0, ttl=137, seed=123456789)
        address = sim.start()
        try:
            self.assertTrue(sim.ready.is_set())
            packet = query("A", flags=0)
            reply = udp(address, packet)
            snapshot = sim.stats
            self.assertEqual(HEADER.unpack_from(reply), (0xCAFE, 0x8080, 1, 1, 0, 0))
            self.assertEqual(reply[12:len(packet)], packet[12:])
            owner, pos = read_name(reply, len(packet))
            self.assertEqual(owner, "a")
            self.assertEqual(RR.unpack_from(reply, pos), (1, 1, 137, 4))
            # Known vector: CRC32(b'123456789:a') = 0xc21e5d90.
            self.assertEqual(socket.inet_ntoa(reply[pos + RR.size:]), "192.0.2.225")
            self.assertEqual(answer_ip("A.", 123456789), "192.0.2.225")
            self.assertEqual(udp(address, packet), reply)
            self.assertEqual(tcp(address, packet), [reply])
            self.assertEqual(udp(address, query("a", xid=7))[-4:], reply[-4:])
        finally:
            sim.stop()
        self.assertFalse(sim.ready.is_set())
        self.assertEqual(snapshot["qnames"], {"a": 1})
        self.assertEqual(snapshot["counters"]["answered"], 1)
        self.assertEqual(sim.stats["qnames"], {"a": 4})
        self.assertEqual(sim.stats["counters"]["answered"], 4)

    def test_independent_delay_even_with_reused_id(self):
        with UpstreamSim(latency_ms=80) as sim, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.connect(sim.address)
            packets = [query("one.test"), query("two.test")]
            start = time.monotonic()
            for packet in packets:
                sock.send(packet)
            first = sock.recv(65535)
            self.assertGreaterEqual(time.monotonic() - start, 0.075)
            replies = [first, sock.recv(65535)]
            # Observe overlap directly rather than imposing a tight wall-clock
            # deadline on a loaded CI host. Neither request could finish first.
            self.assertEqual(sim.stats["counters"]["inflight_peak"], 2)
            self.assertCountEqual([p[12:len(packets[0])] for p in replies], [p[12:] for p in packets])
            for reply in replies:
                self.assertEqual(HEADER.unpack_from(reply), (0xCAFE, 0x8180, 1, 1, 0, 0))
                name, _ = read_name(reply, 12)
                self.assertEqual(socket.inet_ntoa(reply[-4:]), answer_ip(name, sim.seed))

    def test_negative_soa_and_suffix_boundaries(self):
        with UpstreamSim(latency_ms=0, ttl=17, nxdomain_suffixes=[".Gone.Test."]) as sim:
            for name in ("absent.INVALID", "gone.test", "child.GoNe.test"):
                packet = query(name)
                reply = udp(sim.address, packet)
                self.assertEqual(HEADER.unpack_from(reply), (0xCAFE, 0x8183, 1, 0, 1, 0))
                self.assertEqual(reply[12:len(packet)], packet[12:])
                zone, pos = read_name(reply, len(packet))
                self.assertTrue(not zone or name.lower() == zone or name.lower().endswith("." + zone))
                kind, cls, ttl, size = RR.unpack_from(reply, pos)
                self.assertEqual((kind, cls, ttl), (6, 1, 17))
                pos += RR.size
                self.assertEqual(len(reply) - pos, size)
                _, pos = read_name(reply, pos)  # MNAME
                _, pos = read_name(reply, pos)  # RNAME
                self.assertEqual(struct.unpack("!5I", reply[pos:])[-1], 17)  # MINIMUM
            self.assertEqual(HEADER.unpack_from(udp(sim.address, query("notgone.test")))[1], 0x8180)
            self.assertEqual(sim.stats["counters"]["nxdomain"], 3)

    def test_malformed_frames_do_not_poison_pipeline(self):
        packet = query("ok.test")
        edns = packet[:10] + b"\0\1" + packet[12:] + b"\0" + RR.pack(41, 1232, 0x8000, 0)
        bad = [b"", b"short", packet[:-1], packet + b"x", packet[:-4] + b"\0\x1c\0\1",
               packet[:12] + b"\xc0\x0c\0\1\0\1", query("a" * 64), query("test", flags=0x8100),
               packet[:4] + b"\0\2" + packet[6:], edns[:-1]]
        with UpstreamSim(latency_ms=0) as sim:
            replies = tcp(sim.address, *bad, packet, edns)
            self.assertCountEqual(replies, [udp(sim.address, packet), udp(sim.address, edns)])
            self.assertEqual(sorted(HEADER.unpack_from(r)[-1] for r in replies), [0, 1])
            counts = sim.stats["counters"]
            self.assertEqual(counts["malformed"], len(bad))
            self.assertEqual(counts["received"], len(bad) + 4)
            self.assertEqual(counts["answered"], 4)
            self.assertEqual(sim.stats["qnames"], {"ok.test": 4})

    def test_reject_non_loopback_and_invalid_configuration(self):
        for options in (dict(listen="0.0.0.0:0"), dict(listen="192.0.2.1:53"), dict(listen="localhost:0"),
                        dict(listen="127.0.0.1:65536"), dict(latency_ms=-1), dict(ttl=2**31),
                        dict(nxdomain_suffixes=["."])):
            with self.subTest(options=options), self.assertRaises(ValueError):
                UpstreamSim(**options)

    def test_cli_ready_and_final_stats(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=sig), tempfile.TemporaryDirectory() as root:
                ready = Path(root) / "ready.json"
                stats = Path(root) / "stats.json"
                cmd = [sys.executable, "-B", TOOL, "--listen", "127.0.0.1:0", "--latency-ms", "2",
                       "--ttl", "42", "--seed", "13", "--ready-file", ready, "--stats-file", stats,
                       "--nxdomain-suffix", "missing.test", "--nxdomain-suffix", "also.test"]
                with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                    try:
                        self.assertTrue(select.select([proc.stdout], [], [], 5)[0], "no READY line")
                        line = proc.stdout.readline()
                        info = json.loads(ready.read_text())
                        port = info["port"]
                        self.assertGreater(port, 0)
                        self.assertEqual(line, f"READY 127.0.0.1:{port}\n")
                        self.assertEqual(info, dict(host="127.0.0.1", port=port, pid=proc.pid,
                                                    latency_ms=2, ttl=42, seed=13))
                        address = ("127.0.0.1", port)
                        self.assertEqual(HEADER.unpack_from(udp(address, query("X.missing.test")))[1], 0x8183)
                        reply, = tcp(address, query("also.test"))
                        self.assertEqual(HEADER.unpack_from(reply)[1], 0x8183)
                        proc.send_signal(sig)
                        out, err = proc.communicate(timeout=5)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                    self.assertEqual(proc.returncode, 0, err)
                    self.assertEqual(out, "")
                result = json.loads(stats.read_text())
                self.assertEqual(result["schema_version"], 1)
                self.assertEqual(result["config"], dict(listen=f"127.0.0.1:{port}", latency_ms=2, ttl=42,
                                                        seed=13, nxdomain_suffixes=["invalid", "missing.test", "also.test"]))
                self.assertGreater(result["started_at"], 0)
                self.assertGreaterEqual(result["stopped_at"], result["started_at"])
                self.assertEqual(result["qnames"], {"x.missing.test": 1, "also.test": 1})
                self.assertEqual(result["counters"], dict(received=2, answered=2, udp_requests=1,
                                 tcp_requests=1, nxdomain=2, malformed=0, timeouts=0, inflight_peak=1))


if __name__ == "__main__":
    unittest.main()

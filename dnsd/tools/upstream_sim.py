#!/usr/bin/env python3
"""Deterministic, loopback-only UDP/TCP upstream for DNS latency experiments.

For an IN A question the last octet in 192.0.2.0/24 is 1 + CRC32(key) % 254,
where key is ASCII '<decimal seed>:<lowercase name without the trailing dot>'.
The invalid zone and any additional configured suffixes instead yield NXDOMAIN.
"""

import argparse
import asyncio
from concurrent.futures import Future
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import signal
import socket
import struct
import tempfile
import threading
import time
from zlib import crc32


HEADER = struct.Struct("!6H")
RR = struct.Struct("!HHIH")
IN_A = b"\x00\x01\x00\x01"
MAX_QNAMES = 4096
TCP_FRAME_TIMEOUT = 5


def _address(qname, seed):
    key = f"{seed}:{qname.removesuffix('.').lower()}".encode("ascii")
    return bytes((192, 0, 2, 1 + crc32(key) % 254))


def answer_ip(qname: str, seed: int) -> str:
    """Return the dotted address for a positive answer, independent of transport and ID."""
    return socket.inet_ntoa(_address(qname, seed))


def _suffix(value):
    name = value.removeprefix(".").removesuffix(".").lower()
    if (not name.isascii() or "\0" in name or len(name) > 253
            or any(not 1 <= len(label) <= 63 for label in name.split("."))):
        raise ValueError(f"invalid NXDOMAIN suffix: {value!r}")
    return name


def _parse(packet):
    if len(packet) < HEADER.size:
        return None
    xid, flags, qd, an, ns, ar = HEADER.unpack_from(packet)
    if flags & ~0x0130 or qd != 1 or an or ns or ar > 1:  # only RD, AD and CD allowed
        return None
    labels = []
    pos = HEADER.size
    while pos < min(len(packet), HEADER.size + 255):
        size = packet[pos]
        pos += 1
        if not size:
            break
        if size > 63:  # no prior name for a compression pointer in the first question
            return None
        label = packet[pos:pos + size]
        if not label.isascii() or b"." in label or b"\0" in label:
            return None
        labels.append(label)
        pos += size
    else:
        return None
    if packet[pos:pos + 4] != IN_A:
        return None
    pos += 4
    question = packet[HEADER.size:pos]
    opt = b""
    if ar:
        # Accept a single root-owned EDNS0 OPT. Validate but never reflect client options.
        if pos + 1 + RR.size > len(packet) or packet[pos] != 0:
            return None
        kind, _, edns, length = RR.unpack_from(packet, pos + 1)
        pos += 1 + RR.size
        if kind != 41 or edns >> 16 or pos + length != len(packet):
            return None
        while pos < len(packet):
            if pos + 4 > len(packet):
                return None
            pos += 4 + struct.unpack_from("!H", packet, pos + 2)[0]
        opt = b"\0" + RR.pack(41, 1232, edns & 0x8000, 0)
    if pos != len(packet):
        return None
    name = b".".join(labels).decode("ascii").lower()
    return xid, flags, name, question, opt


async def _read_frame(reader):
    prefix = await reader.read(2)
    if not prefix:  # clean EOF between frames, not a truncated request
        return None
    if len(prefix) == 1:
        prefix += await reader.readexactly(1)
    size = int.from_bytes(prefix, "big")
    return await reader.readexactly(size)


class UpstreamSim(asyncio.DatagramProtocol):
    """One background event loop per run. Use start()/stop() or a with block."""

    def __init__(self, listen="127.0.0.1:0", *, latency_ms=500, ttl=30, seed=73,
                 nxdomain_suffixes=()):
        host, _, port = listen.partition(":")
        if not IPv4Address(host).is_loopback or not port.isdecimal() or int(port) > 65535:
            raise ValueError("listen must be a loopback IPv4:port (0..65535)")
        if latency_ms < 0 or not 0 <= ttl < 2**31 or not 0 <= seed < 2**64:
            raise ValueError("expected nonnegative latency, 31-bit TTL and unsigned 64-bit seed")
        self.address = host, int(port)
        self.latency_ms = latency_ms
        self.ttl = ttl
        self.seed = seed
        self._suffixes = tuple(dict.fromkeys(("invalid", *map(_suffix, nxdomain_suffixes))))
        self._tails = tuple("." + suffix for suffix in self._suffixes)
        self._a = b"\xc0\x0c" + RR.pack(1, 1, ttl, 4)
        # A synthetic root zone covers every configured suffix. SOA TTL == MINIMUM.
        soa = b"\x02ns\x04test\0\x0ahostmaster\x04test\0" + struct.pack("!5I", 1, 3600, 600, 86400, ttl)
        self._soa = b"\0" + RR.pack(6, 1, ttl, len(soa)) + soa
        self.ready = threading.Event()
        self._thread = None
        self._datagrams = set()
        self._lock = threading.Lock()
        self._started_at = self._stopped_at = None
        self._inflight = 0
        self._counters = dict(received=0, answered=0, udp_requests=0, tcp_requests=0,
                              nxdomain=0, malformed=0, timeouts=0, inflight_peak=0)
        self._qnames = {}

    @property
    def stats(self):
        """Snapshot; timestamps are Unix seconds, qnames track the first MAX_QNAMES names."""
        with self._lock:
            return {
                "schema_version": 1,
                "config": dict(listen="%s:%d" % self.address, latency_ms=self.latency_ms,
                               ttl=self.ttl, seed=self.seed, nxdomain_suffixes=list(self._suffixes)),
                "started_at": self._started_at, "stopped_at": self._stopped_at,
                "counters": self._counters.copy(), "qnames": self._qnames.copy(),
            }

    def start(self) -> tuple[str, int]:
        if self._thread is not None:
            raise RuntimeError("simulator already started")
        bound = Future()
        self._thread = threading.Thread(target=asyncio.run, args=(self._serve(bound),), daemon=True)
        self._thread.start()
        return bound.result()

    async def _serve(self, bound):
        self._loop = asyncio.get_running_loop()
        self._shutdown = asyncio.Event()
        try:
            async with await asyncio.start_server(self._tcp, *self.address, family=socket.AF_INET) as tcp:
                self.address = tcp.sockets[0].getsockname()
                self._udp, _ = await self._loop.create_datagram_endpoint(lambda: self, local_addr=self.address)
                self._started_at = time.time()
                self.ready.set()
                bound.set_result(self.address)
                try:
                    await self._shutdown.wait()
                finally:
                    for task in self._datagrams:
                        task.cancel()
                    self._udp.close()
        except Exception as exc:
            if bound.done():
                raise
            bound.set_exception(exc)  # propagate startup failures to the calling thread

    def stop(self):
        if self.ready.is_set():
            self._loop.call_soon_threadsafe(self._shutdown.set)
            self._thread.join()
            self._stopped_at = time.time()
            self.ready.clear()

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    def datagram_received(self, data, addr):
        self._receive(data, "udp", addr, self._datagrams)

    async def _tcp(self, reader, writer):
        pending = set()
        # A client may wait for a delayed reply before sending its next frame.
        frame_timeout = TCP_FRAME_TIMEOUT + self.latency_ms / 1000
        try:
            while True:
                packet = await asyncio.wait_for(_read_frame(reader), frame_timeout)
                if packet is None:
                    if pending:
                        await asyncio.gather(*pending)
                    return
                self._receive(packet, "tcp", writer, pending)
        except asyncio.IncompleteReadError:
            self._receive(b"", "tcp", writer, pending)
        except asyncio.TimeoutError:
            with self._lock:
                self._counters["timeouts"] += 1
        except ConnectionError:
            pass  # peer reset
        finally:
            for task in pending:
                task.cancel()
            writer.close()

    def _receive(self, data, transport, target, pending):
        query = _parse(data)
        with self._lock:
            c = self._counters
            c["received"] += 1
            c[transport + "_requests"] += 1
            if query is None:
                c["malformed"] += 1
                return
            xid, flags, name, question, opt = query
            if name in self._qnames or len(self._qnames) < MAX_QNAMES:
                self._qnames[name] = self._qnames.get(name, 0) + 1
            self._inflight += 1
            c["inflight_peak"] = max(c["inflight_peak"], self._inflight)

        nx = name in self._suffixes or name.endswith(self._tails)
        flags = 0x8080 | (flags & 0x0110) | (3 if nx else 0)  # QR, RA, echoed RD/CD
        header = HEADER.pack(xid, flags, 1, not nx, nx, bool(opt))
        record = self._soa if nx else self._a + _address(name, self.seed)
        response = header + question + record + opt
        # Task ownership is per request, never keyed by ID: retries and pipelined
        # requests cannot overwrite one another's question or destination.
        task = asyncio.create_task(self._deliver(response, nx, transport, target))
        pending.add(task)
        task.add_done_callback(pending.discard)

    async def _deliver(self, response, nx, transport, target):
        try:
            if self.latency_ms:
                await asyncio.sleep(self.latency_ms / 1000)
            with self._lock:
                if transport == "udp":
                    self._udp.sendto(response, target)
                else:
                    target.write(struct.pack("!H", len(response)) + response)
                self._counters["answered"] += 1
                self._counters["nxdomain"] += nx
            if transport == "tcp":
                await target.drain()
        except ConnectionError:
            pass  # peer closed before the delay elapsed
        finally:
            self._inflight -= 1


def _write_json(path, data):
    out = tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False)
    try:
        with out:
            json.dump(data, out, sort_keys=True)
            out.write("\n")
        os.replace(out.name, path)
    except OSError:
        Path(out.name).unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="127.0.0.1:0", metavar="IPv4:port")
    parser.add_argument("--latency-ms", type=int, default=500)
    parser.add_argument("--ttl", type=int, default=30)
    parser.add_argument("--seed", type=int, default=73)
    parser.add_argument("--nxdomain-suffix", action="append", default=[])
    parser.add_argument("--ready-file", type=Path)
    parser.add_argument("--stats-file", type=Path)
    args = parser.parse_args()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    try:
        with UpstreamSim(args.listen, latency_ms=args.latency_ms, ttl=args.ttl, seed=args.seed,
                         nxdomain_suffixes=args.nxdomain_suffix) as sim:
            host, port = sim.address
            if args.ready_file:
                _write_json(args.ready_file, dict(host=host, port=port, pid=os.getpid(),
                                                 latency_ms=sim.latency_ms, ttl=sim.ttl, seed=sim.seed))
            print(f"READY {host}:{port}", flush=True)
            stop.wait()
        if args.stats_file:
            _write_json(args.stats_file, sim.stats)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()

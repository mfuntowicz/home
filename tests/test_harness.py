"""Offline regression tests for the measurement and exit-test harnesses."""

import socket
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from harness_db import open_readonly
from measurements import HarnessFailure, host_metadata, io_report
from stage5_exit import Connector, fresh_readback, send_frame


class HarnessTests(unittest.TestCase):
    def test_live_reader_sees_committed_wal_and_cannot_modify_or_create(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "home #1?mode=rw%20.db"
            with self.assertRaises(sqlite3.OperationalError):
                open_readonly(path)
            self.assertFalse(path.exists())
            with closing(sqlite3.connect(path)) as writer:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE observations (value INTEGER)")
                writer.execute("INSERT INTO observations VALUES (7)")
                writer.commit()
                wal = Path(f"{path}-wal")
                before = wal.read_bytes()
                with closing(open_readonly(path)) as reader:
                    self.assertEqual(reader.execute("SELECT value FROM observations").fetchall(), [(7,)])
                    with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
                        reader.execute("DELETE FROM observations")
                self.assertEqual(wal.read_bytes(), before)
                writer.execute("INSERT INTO observations VALUES (8)")
                writer.commit()
                with closing(open_readonly(path)) as reader:
                    self.assertEqual(reader.execute("SELECT sum(value) FROM observations").fetchone(), (15,))

    def test_host_labels_distinguish_board_hardware_from_device_simulation(self):
        host = SimpleNamespace(sysname="Linux", nodename="dev", machine="x86_64", release="6.18-WSL2")
        self.assertTrue(host_metadata(host, board=False)["simulated"])
        self.assertFalse(host_metadata(host, board=True)["simulated"])
        host.nodename, host.machine, host.release = "lab", "aarch64", "6.8.0"
        native = host_metadata(host, board=False)
        self.assertFalse(native["simulated"])
        self.assertIsNone(native["hardware"]["board"])
        result = host_metadata(host, board=True)
        self.assertFalse(result["simulated"])
        self.assertTrue(result["simulated_devices"])
        self.assertEqual(result["hardware"], {
            "os": "Linux", "host": "lab", "machine": "aarch64", "kernel": "6.8.0", "board": "VENTUNO Q",
        })

    def test_auto_io_reports_whole_ring_and_per_operation_fallback(self):
        ops = [{"op": name, "backend": "fallback", "fallback_reason": "ring_denied",
                "submitted": 1, "fallback_runs": 1} for name in ("read", "write", "accept", "connect")]
        probe = {"backend": "fallback", "fallback_reason": "ring_denied", "ring_attempted": True,
                 "is_linux": True, "ring_created": False, "ops": ops}
        summary = {"probe": probe, "io_workload": {"ok": True}}
        report = io_report(summary, forced=False)
        self.assertEqual(report["fallback_reason"], "ring_denied")
        self.assertEqual(report["fallback_runs_total"], 4)
        for reason in ("", "none", "forced_fallback", "test_backend"):
            with self.assertRaises(HarnessFailure):
                io_report({**summary, "probe": {**probe, "fallback_reason": reason}}, forced=False)
        forced_ops = [{**op, "fallback_reason": "forced_fallback"} for op in ops]
        forced = {**probe, "ops": forced_ops, "fallback_reason": "forced_fallback", "ring_attempted": False}
        self.assertEqual(io_report({**summary, "probe": forced}, forced=True)["submitted_total"], 4)
        with self.assertRaises(HarnessFailure):
            io_report(summary, forced=True)
        forced_ops[0]["fallback_runs"] = 0
        with self.assertRaises(HarnessFailure):
            io_report({**summary, "probe": forced}, forced=True)
        probe.update(backend="linux_io_uring", fallback_reason="none", ring_created=True)
        for op in ops[:3]:
            op.update(backend="linux_io_uring", fallback_reason="none", fallback_runs=0)
        ops[3]["fallback_reason"] = "operation_unsupported"
        self.assertEqual(io_report(summary, forced=False)["fallback_runs_total"], 1)
        ops[3]["fallback_reason"] = "none"
        with self.assertRaises(HarnessFailure):
            io_report(summary, forced=False)
        probe["ops"] = []
        with self.assertRaises(HarnessFailure):
            io_report(summary, forced=False)

    def test_readback_waits_for_the_matching_outcome_not_an_acknowledgment(self):
        board, peer = socket.socketpair()
        with board, peer:
            for command_id, status in (("light", "accepted"), ("light", "submitted"),
                                       ("other", "confirmed"), ("light", "confirmed"), ("cover", "assumed")):
                send_frame(board, {"kind": "result", "body": {"command_id": command_id, "status": status}})
            board.shutdown(socket.SHUT_WR)
            connector = Connector(peer)
            self.assertEqual(connector.wait_result("light", terminal=True)["body"]["status"], "confirmed")
            self.assertEqual(connector.wait_result("cover", terminal=True)["body"]["status"], "assumed")

    def test_readback_requires_new_revision_time_confirmed_quality_and_typed_value(self):
        observed = {"revision": "10", "observed_utc_ms": 100, "quality": "confirmed", "value": True}
        self.assertTrue(fresh_readback(observed, True, "9", 100))
        for change in ({"revision": "9"}, {"observed_utc_ms": 99}, {"quality": "assumed"},
                       {"value": 1}, {"value": False}, {"pending_command_id": "still-pending"}):
            self.assertFalse(fresh_readback({**observed, **change}, True, "9", 100), change)


if __name__ == "__main__":
    unittest.main()

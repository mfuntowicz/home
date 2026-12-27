#!/usr/bin/env python3
"""DNS load benchmark arithmetic, evidence semantics and loopback-only CLI tests."""

from itertools import islice
from pathlib import Path
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools/dns_load_bench.py"
DNSD = Path(os.environ.get("DNSD_BIN", TOOL.parents[2] / "zig-out/bin/dnsd"))
sys.path.insert(0, str(TOOL.parent))
try:
    import dns_load_bench as bench
    from upstream_sim import UpstreamSim
finally:
    sys.path.pop(0)


class EvidenceTest(unittest.TestCase):
    def test_schedule_is_replayable_disjoint_and_seeded(self):
        def schedule(seed):
            hits = bench.hit_names(seed, "bench.test")
            misses = tuple(islice(bench.miss_names(seed, "bench.test"), 500))
            return hits, misses

        hits, misses = schedule(83)
        self.assertEqual((hits, misses), schedule(83))
        self.assertTrue(set(hits).isdisjoint(misses))
        self.assertEqual(len(set(misses)), len(misses))
        other_hits, other_misses = schedule(84)
        self.assertTrue(set(hits + misses).isdisjoint(other_hits + other_misses))
        for name in hits + misses[:2]:
            self.assertTrue(name.endswith(".bench.test"))
            self.assertEqual(bench.question(name)[-5:], b"\x00\x00\x01\x00\x01")

    def test_nearest_rank_and_qps_use_all_successes_not_raw_sample_or_failures(self):
        samples = bench.Samples()
        for value in range(1000, 0, -1):
            samples.record("h.test", 1, 0, value, "NOERROR", [], None)
        samples.record("h.test", 2, 0, 1, "SERVFAIL", [], "SERVFAIL")
        samples.record("h.test", 3, 0, 1000000, None, [], "timeout")
        stats = samples.statistics(2_000_000_000)
        self.assertEqual((stats["p50_ns"], stats["p95_ns"], stats["p99_ns"], stats["max_ns"]),
                         (500, 950, 990, 1000))
        self.assertEqual((stats["attempts"], stats["failures"], stats["timeouts"], stats["qps"]),
                         (1002, 2, 1, 500))
        self.assertLess(len(samples.rows), stats["samples"])
        self.assertIsNone(bench.Samples().statistics(10)["p50_ns"])

    def test_changed_rrset_not_counted_as_hit(self):
        expected = {"h.test": [("h.test", "A", "192.0.2.1")]}
        self.assertEqual(bench.validate("h.test", "NOERROR", [("h.test", "A", "192.0.2.2")],
                                        expected, None), "changed_answer")
        self.assertEqual(bench.validate("h.test", "SERVFAIL", [], expected, None), "SERVFAIL")

    def test_verdict_never_substitutes_client_latency_or_claims_empty_cache(self):
        summary = dict(mode="cache-hit-isolation", blocked=[], upstream_stats=None, server_latency=None,
                       hit=dict(successes=4, failures=0, max_ns=90000), miss=dict(successes=1, failures=0))
        verdict = bench.verdicts(summary)
        self.assertIsNone(verdict["server_cache_hit_under_100us"])
        self.assertIsNone(verdict["cache_hit_verified"])
        self.assertTrue(verdict["client_cache_hit_under_100us"])
        self.assertTrue(any("cached_total" in reason for reason in summary["blocked"]))
        for count, maximum, result in [(0, 0, None), (4, 99999, True), (4, 100000, False)]:
            with self.subTest(count=count, maximum=maximum):
                summary.update(blocked=[], server_latency=dict(cached_total=dict(count=count, max_ns=maximum)))
                self.assertIs(bench.verdicts(summary)["server_cache_hit_under_100us"], result)
        summary["hit"].update(successes=0, failures=4, max_ns=None)
        verdict = bench.verdicts(summary)
        self.assertIsNone(verdict["server_cache_hit_under_100us"])
        self.assertIsNone(verdict["client_cache_hit_under_100us"])

    def test_incomplete_delivery_cannot_pass_server_target(self):
        for field in ("output_drops", "pending_udp_replies"):
            with self.subTest(field=field):
                summary = dict(mode="cache-hit-isolation", blocked=[], upstream_stats=None,
                               hit=dict(successes=1, failures=0, max_ns=90000),
                               miss=dict(successes=1, failures=0),
                               server_latency={"cached_total": dict(count=1, max_ns=5000), field: 1})
                verdict = bench.verdicts(summary)
                self.assertIsNone(verdict["server_cache_hit_under_100us"])
                self.assertFalse(verdict["cache_hit_verified"])
                self.assertTrue(any(field in reason for reason in summary["blocked"]))

    def test_upstream_requery_prevents_cache_claim(self):
        names = bench.hit_names(14, "bench.test")
        counts = dict.fromkeys(names, 1)
        counts[names[0]] += 1
        summary = dict(mode="cache-hit-isolation", blocked=[], options=dict(seed=14, zone="bench.test"),
                       server_latency=dict(cached_total=dict(count=9, max_ns=5000)),
                       upstream_stats=dict(qnames=counts, counters=dict(received=len(names) + 2)),
                       hit=dict(successes=10, failures=0, max_ns=60000), miss=dict(successes=1, failures=0))
        verdict = bench.verdicts(summary)
        self.assertFalse(verdict["cache_hit_verified"])
        self.assertIsNone(verdict["server_cache_hit_under_100us"])

    def test_saturation_needs_an_observed_limit(self):
        def level(n, qps, p99=50000, failures=0):
            return dict(hit_concurrency=n, hit=dict(qps=qps, p99_ns=p99, failures=failures, successes=100))

        rising = [level(1, 100), level(2, 170)]
        self.assertFalse(bench.saturation(rising)["observed"])
        self.assertIsNone(bench.saturation(rising)["first_limited_level"])
        for high, reason in [(level(4, 174), "qps_plateau"), (level(4, 220, 500000), "p99_limit"),
                             (level(4, 220, failures=1), "failed_requests")]:
            report = bench.saturation(rising + [high])
            self.assertTrue(report["observed"])
            self.assertEqual((report["last_improving_level"], report["first_limited_level"], report["reason"]),
                             (2, 4, reason))


class LoopbackTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.output = Path(temp.name) / "evidence"

    def run_bench(self, *args, expected_exit=0):
        proc = subprocess.run([sys.executable, "-B", TOOL, "--output", self.output, *args],
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, expected_exit, proc.stderr)
        summary = json.loads((self.output / "summary.json").read_text())
        rows = [json.loads(line) for line in (self.output / "raw.jsonl").read_text().splitlines()]
        return summary, rows

    def test_existing_endpoint_ramp_without_server_telemetry(self):
        with UpstreamSim(latency_ms=1) as endpoint:
            summary, rows = self.run_bench("--dnsd", "%s:%d" % endpoint.address, "--mode", "sustained",
                                           "--levels", "1,2", "--step-seconds", "0.04")
        self.assertIsNone(summary["server_latency"])
        self.assertIsNone(summary["server_cache_hit_under_100us"])
        self.assertTrue(summary["blocked"])
        self.assertEqual([level["hit_concurrency"] for level in summary["levels"]], [1, 2])
        successes = sum(level["hit"]["successes"] for level in summary["levels"])
        self.assertEqual(summary["hit"]["successes"], successes)
        self.assertEqual(summary["qps"], successes * 1_000_000_000 / summary["elapsed_ns"])
        warm = {row["qname"] for row in rows if row["phase"] == "warmup"}
        self.assertTrue(all(row["qname"] in warm and row["attempts"] == 1 for row in rows))
        self.assertTrue(all(level["hit"]["successes"] > 0 for level in summary["levels"]))

    def test_ai_waits_for_readiness_and_preserves_output_after_load(self):
        with UpstreamSim(latency_ms=2) as endpoint:
            marker = self.output / "active"
            # Hold the command open until the DNS window is complete, not for
            # an assumed wall-clock duration on a potentially busy test host.
            script = ("import pathlib, sys, time\n"
                      "pathlib.Path(sys.argv[1]).touch()\n"
                      "while 'measurement' not in pathlib.Path(sys.argv[2]).read_text(): time.sleep(.005)\n"
                      "print('inference complete'); print('diagnostic', file=sys.stderr)")
            command = shlex.join([sys.executable, "-c", script, str(marker), str(self.output / "raw.jsonl")])
            summary, rows = self.run_bench("--dnsd", "%s:%d" % endpoint.address, "--mode", "ai-concurrent",
                                           "--ai-command", command, "--ai-ready-file", marker,
                                           "--duration-s", "0.04", "--hit-concurrency", "1",
                                           "--miss-concurrency", "2", "--ai-timeout-s", "3")
        ai = summary["ai"]
        self.assertEqual((ai["command"], ai["exit_code"], ai["timed_out"]), (command, 0, False))
        self.assertEqual((ai["stdout_tail"], ai["stderr_tail"]), ("inference complete\n", "diagnostic\n"))
        self.assertTrue(ai["active_full_window"])
        self.assertEqual(ai["overlap_ns"], summary["issue_window_ns"])
        self.assertGreater(summary["hit"]["successes"], 0)
        misses = [row["qname"] for row in rows if row["category"] == "miss"]
        self.assertTrue(misses)
        self.assertEqual(len(set(misses)), len(misses))
        self.assertEqual(summary["qps"], (summary["hit"]["successes"] + summary["miss"]["successes"])
                         * 1_000_000_000 / summary["elapsed_ns"])

    def test_exited_ai_does_not_produce_concurrent_results(self):
        with UpstreamSim(latency_ms=1) as endpoint:
            summary, rows = self.run_bench("--dnsd", "%s:%d" % endpoint.address, "--mode", "ai-concurrent",
                                           "--ai-command", "printf error >&2; exit 7", expected_exit=1)
        self.assertEqual(summary["ai"]["exit_code"], 7)
        self.assertEqual(summary["ai"]["stderr_tail"], "error")
        self.assertEqual(summary["ai"]["overlap_ns"], 0)
        self.assertTrue(all(row["phase"] == "warmup" for row in rows))
        self.assertIsNone(summary["client_cache_hit_under_100us"])

    def test_ai_deadline_stops_the_process_group_during_warmup(self):
        with UpstreamSim(latency_ms=1) as endpoint:
            command = shlex.join([sys.executable, "-c", "import signal; signal.pause()"])
            summary, _ = self.run_bench("--dnsd", "%s:%d" % endpoint.address, "--mode", "ai-concurrent",
                                        "--ai-command", command, "--ai-timeout-s", "0.08", expected_exit=1)
        self.assertTrue(summary["ai"]["timed_out"])
        self.assertLess(summary["ai"]["exit_code"], 0)
        self.assertIsNone(summary["server_cache_hit_under_100us"])

    @unittest.skipUnless(DNSD.is_file() and os.access(DNSD, os.X_OK), "build dnsd or set DNSD_BIN")
    def test_controlled_cache_isolation(self):
        summary, rows = self.run_bench("--dnsd-bin", DNSD, "--upstream-latency-ms", "25",
                                       "--ready-timeout-s", "2",
                                       "--duration-s", "0.12", "--hit-concurrency", "2", "--miss-concurrency", "2")
        self.assertEqual(summary["blocked"], [])
        self.assertTrue(summary["cache_hit_verified"])
        self.assertGreater(summary["hit"]["successes"], 0)
        self.assertGreater(summary["miss"]["successes"], 0)
        self.assertEqual(summary["hit"]["failures"] + summary["miss"]["failures"], 0)
        cached = summary["server_latency"]["cached_total"]
        self.assertGreater(cached["count"], 0)
        self.assertEqual(summary["server_cache_hit_under_100us"], cached["max_ns"] < 100000)
        stats = summary["upstream_stats"]
        self.assertEqual(stats["counters"]["received"], summary["warmup"]["successes"] + summary["miss"]["successes"])
        for row in rows:
            if row["phase"] == "warmup":
                self.assertEqual(stats["qnames"][row["qname"]], 1)
        self.assertTrue(all(row["attempts"] == 1 and not row["timeout"] for row in rows))


if __name__ == "__main__":
    unittest.main()

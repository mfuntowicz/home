#!/usr/bin/env python3
"""Exercise the fairness wrapper and the real paired runner on loopback only."""

from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

if __package__:
    from .resolver_bench_test import fixture
else:
    from resolver_bench_test import fixture


TOOL = Path(__file__).resolve().parents[1] / "tools/fair_pihole_bench.py"
UPSTREAM = "ns0.fdn.fr:853/dot"
SCHEDULE = dict(seed=73, rounds=2, tcp_rounds=1, timeout_ms=300, retries=1, concurrency=2)


class FairnessTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.pihole = fixture(self.stack, False)
        self.dnsd = fixture(self.stack, False)

    def compare(self, *options, expected=0, path_class="loopback-same-host", upstream=UPSTREAM,
                attest=True, pihole=None):
        output = Path(self.stack.enter_context(tempfile.TemporaryDirectory(dir=self.root))) / "result"
        command = [sys.executable, "-B", TOOL, "--output", output, "--pihole", pihole or self.pihole,
                   "--dnsd", self.dnsd, "--pihole-upstream", upstream, "--dnsd-upstream", " NS0.FDN.FR.:853/TLS ",
                   "--path-class", path_class, *options]
        if attest:
            command.append("--equivalent-path")
        for name, value in SCHEDULE.items():
            command.extend(("--" + name.replace("_", "-"), str(value)))
        proc = subprocess.run(command, text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, expected, proc.stderr + proc.stdout)
        report = json.loads((output / "fairness.json").read_bytes())
        summary = (output / "paired/summary.json").read_bytes()
        self.assertEqual(report["paired"]["summary_sha256"], sha256(summary).hexdigest())
        self.assertEqual(report["status"], "unfair" if expected else "fair")
        self.assertIn("Fairness: " + report["status"], proc.stdout)
        return report, json.loads(summary), proc.stdout

    def test_equivalent_path_and_upstream_preserve_paired_schedule_and_evidence(self):
        config = self.root / "dnsd.json"
        config.write_text(json.dumps({
            "public_upstream": {"address": "192.0.2.1", "port": 853, "tls_server_name": "ns0.fdn.fr",
                                "name": "private-secret"},
            "destinations": [{"name": "router", "address": "192.0.2.2"}], "token": "config-secret",
        }))
        path = self.root / "path.json"
        facts = {"interfaces": ["lo"], "route": "local", "rtt_ms": {"pihole": 0.1, "dnsd": 0.2}}
        path.write_text(json.dumps(facts))
        report, summary, table = self.compare("--dnsd-config", config, "--client-host", "fixture",
                                              "--path-evidence", path, "--pihole-config-summary", "pi-secret")
        self.assertEqual(report["reasons"], [])
        self.assertEqual(report["upstreams"], {"dnsd": UPSTREAM, "pihole": UPSTREAM})
        self.assertEqual(report["dnsd_config"]["sha256"], sha256(config.read_bytes()).hexdigest())
        self.assertEqual(report["dnsd_config"]["facts"]["destinations"], [{"address": "192.0.2.2", "port": 53}])
        self.assertEqual(report["pihole_config_summary_sha256"], sha256(b"pi-secret").hexdigest())
        self.assertNotIn("secret", json.dumps(report) + table)
        self.assertEqual(report["path"]["evidence"], {"sha256": sha256(path.read_bytes()).hexdigest(), "facts": facts})
        self.assertEqual(report["path"]["client_host"], "fixture")
        self.assertEqual(summary["status"], "complete")
        self.assertEqual({key: summary["options"][key] for key in SCHEDULE}, SCHEDULE)
        for transport, stage, samples in (("udp", "concurrent", 10), ("tcp", "mixed", 5)):
            overall = summary[transport][stage]["overall"]
            self.assertEqual(report["paired"][transport][stage]["overall"], overall)
            self.assertEqual(overall["pihole"]["samples"], samples)
            self.assertEqual(overall["dnsd"]["samples"], samples)
            row = next(line for line in table.splitlines() if line.split()[:2] == [transport, stage])
            self.assertEqual(row.split()[2:], [f"{overall[name][key] / 1e6:.3f}" for name in ("pihole", "dnsd")
                                               for key in ("p50_ns", "p95_ns")])

    def test_attestation_cannot_override_mismatched_upstream_or_path(self):
        report, summary, _ = self.compare(expected=2, upstream="119.29.29.29:53/udp",
                                          path_class="lan-wifi-client-ventuno")
        self.assertCountEqual(report["reasons"], ["upstream_mismatch", "path_not_equivalent"])
        self.assertEqual(summary["status"], "complete")

    def test_loopback_still_requires_attestation(self):
        report, _, _ = self.compare(expected=2, attest=False)
        self.assertEqual(report["reasons"], ["path_not_equivalent"])

    def test_config_conflict_overrides_matching_declarations(self):
        config = self.root / "dnsd.json"
        config.write_text(json.dumps({"public_upstream": {"address": "192.0.2.1", "tls_server_name": "ns0.fdn.fr",
                                                         "transport": "dot", "port": 8853}}))
        report, _, _ = self.compare("--dnsd-config", config, expected=2)
        self.assertEqual(report["reasons"], ["dnsd_config_mismatch"])

    def test_removed_public_transport_cannot_attest_a_matching_upstream(self):
        config = self.root / "dnsd.json"
        for extra in ({"transport": "doh"}, {"path": "/private-secret"}):
            with self.subTest(extra=extra):
                config.write_text(json.dumps({"public_upstream": {
                    "address": "192.0.2.1", "tls_server_name": "ns0.fdn.fr", "port": 853, **extra,
                }}))
                report, _, table = self.compare("--dnsd-config", config, expected=2)
                self.assertEqual(report["reasons"], ["dnsd_config_invalid"])
                self.assertNotIn("secret", json.dumps(report) + table)

    def test_missing_and_malformed_evidence_do_not_hide_measurements(self):
        missing = self.root / "missing"
        malformed = self.root / "invalid"
        malformed.write_bytes(b'{"secret":')
        report, summary, _ = self.compare("--path-evidence", missing, "--dnsd-config", malformed, expected=2)
        self.assertCountEqual(report["reasons"], ["path_evidence_missing", "dnsd_config_invalid"])
        self.assertEqual(report["dnsd_config"], {"sha256": sha256(malformed.read_bytes()).hexdigest()})
        self.assertEqual(summary["status"], "complete")
        report, _, _ = self.compare("--path-evidence", malformed, expected=2)
        self.assertEqual(report["reasons"], ["path_evidence_invalid"])

    def test_contradictory_evidence_disqualifies_attested_path(self):
        path = self.root / "path.json"
        path.write_text('{"equivalent_path": false}')
        report, _, _ = self.compare("--path-evidence", path, expected=2)
        self.assertEqual(report["reasons"], ["path_not_equivalent"])

    def test_invalid_udp_probe_cannot_produce_a_fair_comparison(self):
        report, summary, _ = self.compare(expected=1, pihole=fixture(self.stack, False, wrong_id=True))
        self.assertEqual(report["reasons"], ["paired_incomplete"])
        self.assertEqual(summary["status"], "partial")
        self.assertNotIn("pihole", report["paired"]["udp"]["mixed"]["overall"])


if __name__ == "__main__":
    unittest.main()

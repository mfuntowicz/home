#!/usr/bin/env python3
"""Exercise the provisioning CLI against local cache files and real blocklistc."""

import argparse
from email.message import Message
import hashlib
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.request import Request
from urllib.response import addinfourl

DNSD = Path(__file__).resolve().parents[1]
TOOL = DNSD / "tools/blocklist_provider.py"
MANIFEST = DNSD / "blocklists/providers.json"
COMPILER = DNSD.parent / "zig-out/bin/blocklistc"

sys.path.insert(0, str(TOOL.parent))
import blocklist_provider as feeds
sys.path.pop(0)


class FetchGuardTest(unittest.TestCase):
    url = "https://feeds.example/list.txt"

    def test_https_is_required_for_both_manifest_and_redirects(self):
        handler = feeds.HttpsRedirect()
        request = Request(self.url)
        destination = "https://mirror.example/list.txt?version=1"
        redirected = handler.redirect_request(request, None, 302, "Found", {}, destination)
        self.assertEqual(redirected.full_url, destination)
        for bad in ("http://mirror.example/list.txt", "ftp://mirror.example/list.txt",
                    "https://user:password@mirror.example/list.txt", "https://user@mirror.example/",
                    "https://mirror.example/#fragment", "https://mirror.example/#",
                    "https://mirror.example:0/", "https://mirror.example:65536/",
                    "https:///list.txt", "https://mirror.example/\\nlist.txt"):
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    feeds.check_https(bad)
                with self.assertRaises(ValueError):
                    handler.redirect_request(request, None, 302, "Found", {}, bad)

    def test_only_complete_bounded_identity_responses_are_accepted(self):
        body = b"||example.org^\\n"

        def receive(headers, status=200):
            message = Message()
            for name, value in headers:
                message[name] = value
            with addinfourl(BytesIO(body), message, self.url, status) as response:
                return feeds.read_response(response, self.url)

        size = ("Content-Length", str(len(body)))
        self.assertEqual(receive([]), body)
        self.assertEqual(receive([size, ("Content-Encoding", "identity")]), body)
        with self.assertRaises(ValueError):
            receive([], status=206)
        for headers in ([("Content-Encoding", "gzip")], [("Content-Encoding", "identity"), ("Content-Encoding", "br")],
                        [size, size], [size, ("Transfer-Encoding", "chunked")],
                        [("Content-Length", "0")], [("Content-Length", str(feeds.MAX_FILE + 1))],
                        [("Content-Length", "+" + str(len(body)))], [("Content-Length", str(len(body) + 1))],
                        [("Content-Length", str(len(body) - 1))]):
            with self.subTest(headers=headers), self.assertRaises(ValueError):
                receive(headers)


class ProviderTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cache = self.root / "cache"
        self.cache.mkdir()
        self.output = self.root / "snapshot.bin"
        self.sidecar = self.root / "snapshot.bin.json"
        self.manifest = self.root / "providers.json"
        self.config = json.loads(MANIFEST.read_bytes())

    def provision(self, *, success=True):
        self.manifest.write_text(json.dumps(self.config))
        result = subprocess.run(
            [sys.executable, TOOL, "--offline", "--providers", self.manifest, "--cache-dir", self.cache,
             "--blocklistc", COMPILER, "--output", self.output],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result.stderr

    def test_manifest_offline_merge_and_digests_are_reproducible(self):
        sources = {}
        for i, provider in enumerate(self.config["providers"]):
            key = provider["name"]
            raw = (f"[Adblock Plus]\r\n! Version: fixture-{i}\r\n! Number of entries: 2\r\n"
                   f"||shared.example^\r\n||{key}.example^").encode()
            if i % 2:
                raw = b"\xef\xbb\xbf" + raw + b"\n"
            (self.cache / f"{key}.txt").write_bytes(raw)
            if provider["enabled"]:
                sources[key] = raw
        self.provision()
        snapshot = self.output.read_bytes()
        metadata = self.sidecar.read_bytes()
        meta = json.loads(metadata)
        merged = b"".join(sources[k].removeprefix(b"\xef\xbb\xbf").rstrip(b"\n") + b"\n" for k in sorted(sources))
        self.assertEqual((self.cache / "merged.adblock").read_bytes(), merged)
        self.assertEqual(meta["source_sha256"], hashlib.sha256(merged).hexdigest())
        self.assertEqual(meta["source_bytes"], len(merged))
        self.assertEqual(meta["snapshot_bytes"], len(snapshot))
        self.assertEqual(meta["snapshot_sha256"], hashlib.sha256(snapshot).hexdigest())
        self.assertEqual(meta["snapshot_digest"], hashlib.sha256(snapshot[:64] + bytes(32) + snapshot[96:]).hexdigest())
        self.assertEqual(meta["subtree"], len(sources) + 1)
        self.assertEqual([p["name"] for p in meta["providers"]], sorted(sources))
        for record in meta["providers"]:
            raw = sources[record["name"]]
            self.assertEqual(record["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(record["size"], len(raw))
            self.assertIn(f"! Version: {record['version']}\r\n".encode(), raw)
        self.config["providers"].reverse()
        self.provision()
        self.assertEqual(self.output.read_bytes(), snapshot)
        self.assertEqual(self.sidecar.read_bytes(), metadata)

    def test_failed_updates_preserve_last_known_good_outputs(self):
        providers = self.config["providers"]
        for i, provider in enumerate(providers):
            provider["enabled"] = i == 0
        key = providers[0]["name"]
        raw = self.cache / f"{key}.txt"
        raw.write_bytes(b"||good.example^\n")
        self.provision()  # Disabled lists do not require cache files.
        baseline = (self.output.read_bytes(), self.sidecar.read_bytes())
        providers[0]["url"] = "https://different.example/list.txt"
        self.assertIn("mismatch", self.provision(success=False))
        (self.cache / f"{key}.txt.json").unlink()
        raw.write_bytes(b"||bad.example^\n@@||exception.example^\n")
        self.assertIn("unsupported_pattern", self.provision(success=False))
        raw.write_bytes(b"! Number of entries: 2\n||truncated.example^\n")
        self.assertIn("entry count", self.provision(success=False))
        raw.write_bytes(b"||different.example^\n")
        providers[0]["sha256"] = hashlib.sha256(b"||good.example^\n").hexdigest()
        self.assertIn("pin mismatch", self.provision(success=False))
        self.assertEqual((self.output.read_bytes(), self.sidecar.read_bytes()), baseline)
        self.assertEqual((self.cache / "merged.adblock").read_bytes(), b"||good.example^\n")

    def test_cache_size_missing_and_manifest_errors_fail_closed(self):
        provider = self.config["providers"][0]
        provider["enabled"] = True
        self.config["providers"] = [provider]
        self.assertIn("regular file", self.provision(success=False))
        raw = self.cache / (provider["name"] + ".txt")
        with raw.open("wb") as stream:
            stream.truncate((8 << 20) + 1)
        self.assertIn("exceeds", self.provision(success=False))
        raw.write_bytes(b"||good.example^\n")
        for change in ({"url": "http://unsafe.example/list.txt"}, {"name": "../other"}, {"mode": "exact"},
                       {"enabled": "true"}, {"enabled": False}, {"format": "hosts"}, {"license": ""}):
            with self.subTest(change=change):
                self.config["providers"] = [{**provider, **change}]
                self.provision(success=False)
        self.config["providers"] = [provider, provider]
        self.assertIn("duplicate", self.provision(success=False))
        self.assertFalse(self.output.exists())
        self.assertFalse(self.sidecar.exists())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--blocklistc", type=Path, default=COMPILER)
    args, unknown = parser.parse_known_args()
    COMPILER = args.blocklistc.resolve()
    unittest.main(argv=[sys.argv[0], *unknown])

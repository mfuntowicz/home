#!/usr/bin/env python3
"""Provision an offline dnsd snapshot. Only an explicit online run fetches feeds."""

from __future__ import annotations

import argparse
import hashlib
from http.client import HTTPException
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

DNSD = Path(__file__).resolve().parents[1]
MAX_FILE = 8 << 20
MAX_SOURCE = 16 << 20  # blocklistc's hard input limit
MAX_METADATA = 256 << 10
TIMEOUT_SECONDS = 30


def unique_fields(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key!r}")
        result[key] = value
    return result


def read_file(path: Path, limit: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular file: {path}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} exceeds {limit} bytes")
    return data


def read_json(path: Path):
    return json.loads(read_file(path, MAX_METADATA), object_pairs_hook=unique_fields)


def write_json(path: Path, value) -> None:
    data = (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()
    if len(data) > MAX_METADATA:
        raise ValueError("metadata too large")
    path.write_bytes(data)


def metadata_text(value, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or not value.isprintable() or len(value.encode()) > 128:
        raise ValueError(f"invalid {field}: expected 1–128 printable UTF-8 bytes")
    return value


def check_https(url: str) -> None:
    if not isinstance(url, str) or not url.isascii() or not url.isprintable() or " " in url or "\\" in url:
        raise ValueError("invalid provider URL")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or "#" in url or parsed.port == 0:
        raise ValueError("providers and redirects must use HTTPS without credentials or fragments")


class HttpsRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_https(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": "dnsd-blocklist-provider/1", "Accept-Encoding": "identity"})
    with build_opener(HttpsRedirect()).open(request, timeout=TIMEOUT_SECONDS) as response:
        return read_response(response, url)


def read_response(response, url: str) -> bytes:
    encodings = response.headers.get_all("Content-Encoding", [])
    if response.status != 200 or (encodings and (len(encodings) != 1 or encodings[0].lower() != "identity")):
        raise ValueError(f"unexpected HTTP response for {url}")
    lengths = response.headers.get_all("Content-Length", [])
    length = None
    if lengths:
        if len(lengths) != 1 or "Transfer-Encoding" in response.headers or not re.fullmatch(r"[0-9]+", lengths[0]):
            raise ValueError(f"invalid Content-Length for {url}")
        length = int(lengths[0])
        if not 0 < length <= MAX_FILE:
            raise ValueError(f"invalid Content-Length for {url}")
    raw = response.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE or (length is not None and len(raw) != length):
        raise ValueError(f"oversized or truncated response for {url}")
    return raw


def load_manifest(path: Path) -> tuple[str, list[dict]]:
    config = read_json(path)
    if not isinstance(config, dict) or set(config) != {"name", "providers"}:
        raise ValueError("expected a manifest with name and providers")
    name = metadata_text(config["name"], "manifest name")
    providers = config["providers"]
    if not isinstance(providers, list) or not 1 <= len(providers) <= 64:
        raise ValueError("expected 1–64 providers")
    required = {"name", "url", "format", "mode", "enabled", "license", "provenance"}
    seen = set()
    enabled = []
    for provider in providers:
        if not isinstance(provider, dict) or not required <= provider.keys() <= required | {"sha256"}:
            raise ValueError("missing or unknown provider field")
        key = metadata_text(provider["name"], "provider name")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}", key) or key.lower() in seen:
            raise ValueError(f"unsafe or duplicate provider name: {key!r}")
        seen.add(key.lower())
        check_https(provider["url"])
        metadata_text(provider["license"], "license")
        metadata_text(provider["provenance"], "provenance")
        if provider["format"] != "adblock" or provider["mode"] != "subtree":
            raise ValueError(f"{key}: only adblock/subtree is supported")
        if "sha256" in provider and not re.fullmatch(r"[0-9a-f]{64}", metadata_text(provider["sha256"], "sha256")):
            raise ValueError(f"{key}: expected a lowercase SHA-256 pin")
        if not isinstance(provider["enabled"], bool):
            raise ValueError(f"{key}: enabled must be boolean")
        if provider["enabled"]:
            enabled.append(provider)
    if not enabled:
        raise ValueError("no enabled providers")
    return name, sorted(enabled, key=lambda p: p["name"])


def describe(provider: dict, raw: bytes) -> dict:
    key = provider["name"]
    digest = hashlib.sha256(raw).hexdigest()
    if provider.get("sha256", digest) != digest:
        raise ValueError(f"{key}: SHA-256 pin mismatch")
    # Do not translate or discard any filters here. The compiler alone parses
    # the complete input. Check HaGeZi's declared count to catch cut-off files.
    data = raw.removeprefix(b"\xef\xbb\xbf")
    rules = sum(1 for _ in re.finditer(rb"(?m)^[ \t]*\|\|", data))
    count = re.search(rb"(?im)^![ \t]*Number of entries:([^\r\n]*)", data)
    if not rules or (count and int(count[1]) != rules):
        raise ValueError(f"{key}: empty list or incorrect provider entry count")
    header = re.search(rb"(?im)^![ \t]*Version:([^\r\n]*)", data)
    version = metadata_text(header[1].decode().strip(), "provider version") if header else f"sha256:{digest}"
    return {**provider, "sha256": digest, "size": len(raw), "version": version, "rules": rules}


def merge(args, providers: list[dict], stage: Path) -> dict:
    records = []
    digest = hashlib.sha256()
    with (stage / "merged.adblock").open("wb") as merged:
        for provider in providers:
            filename = provider["name"] + ".txt"
            raw = read_file(args.cache_dir / filename, MAX_FILE) if args.offline else download(provider["url"])
            record = describe(provider, raw)
            cache_info = args.cache_dir / (filename + ".json")
            if args.offline and cache_info.exists():
                cached = read_json(cache_info)
                if not isinstance(cached, dict) or any(cached.get(k) != record[k] for k in ("url", "sha256", "size")):
                    raise ValueError(f"{filename}: cached URL, SHA-256 or size mismatch")
            if not args.offline:
                (stage / filename).write_bytes(raw)
            write_json(stage / cache_info.name, record)
            records.append(record)
            data = raw.removeprefix(b"\xef\xbb\xbf")
            separator = b"" if data.endswith(b"\n") else b"\n"
            if merged.tell() + len(data) + len(separator) > MAX_SOURCE:
                raise ValueError(f"merged source exceeds {MAX_SOURCE} bytes")
            for part in (data, separator):
                digest.update(part)
                merged.write(part)
        size = merged.tell()
    return {
        "version": "sha256:" + digest.hexdigest(),
        "source_sha256": digest.hexdigest(),
        "source_bytes": size,
        "providers": records,
        **{field: metadata_text("; ".join(sorted({p[field] for p in records})), field) for field in ("license", "provenance")},
    }


def compile_snapshot(compiler: str, source: Path, snapshot: Path) -> dict:
    subprocess.run([compiler, "compile", "--format", "adblock", "--input", source, "--output", snapshot],
                   stdout=subprocess.DEVNULL, check=True, timeout=120)
    result = subprocess.run([compiler, "validate", snapshot], stdout=subprocess.PIPE, check=True, timeout=120)
    info = re.fullmatch(rb"ok version=(\d+) bytes=(\d+) exact=0 subtree=(\d+) digest=([0-9a-f]{64})\n", result.stdout)
    if not info or int(info[1]) != 2 or int(info[2]) != snapshot.stat().st_size or not int(info[3]):
        raise ValueError("unexpected blocklistc validation result (need v2 with subtree rules)")
    digest = hashlib.sha256()
    with snapshot.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return {
        "snapshot_version": int(info[1]), "snapshot_bytes": int(info[2]), "subtree": int(info[3]),
        "snapshot_digest": info[4].decode(), "snapshot_sha256": digest.hexdigest(),
    }


def provision(args) -> None:
    name, providers = load_manifest(args.providers)
    sidecar = args.output.with_name(args.output.name + ".json")
    inputs = {args.providers.resolve(), (args.cache_dir / "merged.adblock").resolve()}
    for provider in providers:
        for suffix in (".txt", ".txt.json"):
            inputs.add((args.cache_dir / (provider["name"] + suffix)).resolve())
    if args.output.resolve() in inputs or sidecar.resolve() in inputs:
        raise ValueError("snapshot and metadata must not overwrite cache inputs or manifest")
    args.cache_dir.mkdir(parents=True, exist_ok=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.cache_dir) as cache_temp, tempfile.TemporaryDirectory(dir=args.output.parent) as output_temp:
        stage = Path(cache_temp)
        snapshot = Path(output_temp) / "snapshot.bin"
        meta = {"name": name, **merge(args, providers, stage)}
        meta.update(compile_snapshot(args.blocklistc, stage / "merged.adblock", snapshot))
        metadata = Path(output_temp) / "metadata.json"
        write_json(metadata, meta)
        # Never publish a partial download or failed compilation. Every rename
        # stays on one filesystem; a torn snapshot/metadata pair fails its pin.
        for path in stage.iterdir():
            path.replace(args.cache_dir / path.name)
        metadata.replace(sidecar)
        snapshot.replace(args.output)
    print(f"{args.output}: bytes={meta['snapshot_bytes']} subtree={meta['subtree']} sha256={meta['snapshot_sha256']}")
    print(f"metadata={sidecar} source_sha256={meta['source_sha256']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--providers", type=Path, default=DNSD / "blocklists/providers.json")
    parser.add_argument("--cache-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="write snapshot and <snapshot>.json")
    parser.add_argument("--blocklistc", default=str(DNSD.parent / "zig-out/bin/blocklistc"))
    parser.add_argument("--offline", action="store_true", help="only use cached <name>.txt; never open a network connection")
    args = parser.parse_args()
    try:
        provision(args)
    except (OSError, ValueError, HTTPException, subprocess.SubprocessError) as error:
        print(f"blocklist_provider: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

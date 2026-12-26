#!/usr/bin/env python3
"""Generate CycloneDX 1.5 SBOMs for release archives and rewrite checksums.txt.

Stdlib only. For every dist/*.tar.gz and dist/*.zip archive, hash each regular
file member and write dist/<archive basename without archive suffix>.cdx.json.
Then rewrite dist/checksums.txt covering archives and SBOMs. Output is
deterministic for a fixed --timestamp (or SOURCE_DATE_EPOCH).
"""

import argparse
import hashlib
import json
import os
import re
import sys
import tarfile
import time
import zipfile
from pathlib import Path, PurePosixPath

ARCHIVE_SUFFIXES = (".tar.gz", ".zip")


def archive_stem(name: str) -> str:
    for suffix in ARCHIVE_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug or "tool"


def normalize_member_path(raw: str, archive: str) -> str:
    path = raw.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    if not path or path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        raise SystemExit(f"unsafe member path {raw!r} in {archive}")
    parts = PurePosixPath(path).parts
    if any(part == ".." for part in parts):
        raise SystemExit(f"unsafe member path {raw!r} in {archive}")
    return str(PurePosixPath(*parts))


def read_members(archive_path: Path):
    """Yield (member_path, bytes) for every regular file member."""
    name = archive_path.name
    if name.endswith(".tar.gz"):
        with tarfile.open(archive_path, "r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                path = normalize_member_path(member.name, name)
                fh = tar.extractfile(member)
                if fh is None:
                    continue
                with fh:
                    yield path, fh.read()
    elif name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                if info.is_dir() or info.filename.endswith("/"):
                    continue
                path = normalize_member_path(info.filename, name)
                yield path, zf.read(info)
    else:
        return


def resolve_timestamp(value: str | None) -> str:
    if value:
        return value
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        try:
            secs = int(epoch.strip())
        except ValueError:
            raise SystemExit(f"invalid SOURCE_DATE_EPOCH {epoch!r}")
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(secs))
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def build_sbom(archive_path: Path, tool: str, version: str, binary: str, timestamp: str) -> dict:
    archive = archive_path.name
    executable_names = {binary, binary + ".exe"}
    components = []
    for path, data in read_members(archive_path):
        base = PurePosixPath(path).name
        components.append(
            {
                "type": "application" if base in executable_names else "file",
                "name": path,
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}],
                "properties": [
                    {"name": "archive", "value": archive},
                    {"name": "path", "value": path},
                    {"name": "size_bytes", "value": str(len(data))},
                ],
            }
        )
    components.sort(key=lambda c: (archive, next(p["value"] for p in c["properties"] if p["name"] == "path")))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {"type": "application", "name": "agentsec-make-sbom", "version": "1.0.0"}
                ]
            },
            "component": {"type": "application", "name": tool, "version": version},
        },
        "components": components,
    }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", required=True, help="directory containing release archives")
    parser.add_argument("--tool", required=True, help='tool display name, e.g. "Agent Catalog"')
    parser.add_argument("--version", required=True, help="release version (semver, optional leading v)")
    parser.add_argument("--timestamp", default=None, help="RFC3339 UTC timestamp for metadata")
    parser.add_argument("--binary", default=None, help="executable basename (default: slug of --tool)")
    args = parser.parse_args(argv)

    dist = Path(args.dist)
    if not dist.is_dir():
        raise SystemExit(f"dist directory not found: {dist}")
    version = args.version[1:] if args.version.startswith("v") else args.version
    binary = (args.binary or slugify(args.tool)).lower()
    timestamp = resolve_timestamp(args.timestamp)

    archives = sorted(
        (p for p in dist.iterdir() if p.is_file() and p.name.endswith(ARCHIVE_SUFFIXES)),
        key=lambda p: p.name,
    )
    if not archives:
        raise SystemExit(f"no .tar.gz or .zip archives found in {dist}")

    for archive in archives:
        sbom = build_sbom(archive, args.tool, version, binary, timestamp)
        out = dist / (archive_stem(archive.name) + ".cdx.json")
        out.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {out} ({len(sbom['components'])} components)")

    covered = sorted(
        (p for p in dist.iterdir() if p.is_file() and p.name.endswith(ARCHIVE_SUFFIXES + (".cdx.json",))),
        key=lambda p: p.name,
    )
    lines = [f"{sha256_file(p)}  {p.name}" for p in covered]
    (dist / "checksums.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {dist / 'checksums.txt'} ({len(lines)} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

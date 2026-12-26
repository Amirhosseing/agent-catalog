#!/usr/bin/env python3
"""Update Agent Catalog Homebrew, Scoop and winget manifests from checksums.txt.

The release workflow runs this after publishing a tag, using the freshly
generated dist/checksums.txt, so the formula, bucket and winget manifests
always point at the latest release archives and hashes. Deterministic and
idempotent: running it twice with the same inputs produces no diff.
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORMULA = Path("Formula") / "agent-catalog.rb"
BUCKET = Path("bucket") / "agent-catalog.json"
WINGET = Path("packaging") / "winget" / "Amirhosseing.AgentCatalog.yaml"
REPO = "Amirhosseing/agent-catalog"
VERSION = r"[0-9A-Za-z.+-]+"

FORMULA_ASSET_RE = re.compile(
    r"agent-catalog_" + VERSION + r"_(darwin|linux|windows)_(amd64|arm64)\.(tar\.gz|zip)"
)
CHECKSUM_RE = re.compile(r"[0-9a-fA-F]{64}")


def assets(version: str) -> list[str]:
    names = []
    for os_name in ("darwin", "linux"):
        for arch in ("amd64", "arm64"):
            names.append(f"agent-catalog_{version}_{os_name}_{arch}.tar.gz")
    names.append(f"agent-catalog_{version}_windows_amd64.zip")
    return names


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and CHECKSUM_RE.fullmatch(parts[0]):
            name = parts[-1].lstrip("*")
            if "/" in name:
                name = name.rsplit("/", 1)[-1]
            sums[name] = parts[0].lower()
    return sums


def download_url(version: str, asset: str) -> str:
    return f"https://github.com/{REPO}/releases/download/v{version}/{asset}"


def render_formula(text: str, version: str, sums: dict[str, str]) -> str:
    text = re.sub(r'(?m)^(\s*version\s+)"[^"]+"', rf'\g<1>"{version}"', text)
    text = re.sub(r"(releases/download/)v[^/]+/", rf"\g<1>v{version}/", text)
    text = FORMULA_ASSET_RE.sub(
        rf"agent-catalog_{version}_\1_\2.\3",
        text,
    )
    text = re.sub(r'"agent-catalog ' + VERSION + r'"', f'"agent-catalog {version}"', text)
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = re.search(r'releases/download/v[^/]+/(agent-catalog_[^"]+)"', line)
        if m and i + 1 < len(lines) and "sha256" in lines[i + 1]:
            asset = m.group(1)
            if asset not in sums:
                raise SystemExit(f"checksums are missing {asset}")
            lines[i + 1] = re.sub(
                r'sha256 "[0-9a-f]{64}"', f'sha256 "{sums[asset]}"', lines[i + 1]
            )
    return "\n".join(lines) + "\n"


def render_bucket(text: str, version: str, sums: dict[str, str]) -> str:
    data = json.loads(text)
    asset = f"agent-catalog_{version}_windows_amd64.zip"
    if asset not in sums:
        raise SystemExit(f"checksums are missing {asset}")
    data["version"] = version
    entry = data["architecture"]["64bit"]
    entry["url"] = download_url(version, asset)
    entry["hash"] = sums[asset]
    entry["extract_dir"] = f"agent-catalog_{version}_windows_amd64"
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_winget(text: str, version: str, sums: dict[str, str]) -> str:
    asset = f"agent-catalog_{version}_windows_amd64.zip"
    if asset not in sums:
        raise SystemExit(f"checksums are missing {asset}")
    out = []
    pending = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("PackageVersion:"):
            line = f"PackageVersion: {version}"
        elif "RelativeFilePath:" in line:
            line = re.sub(
                r"(agent-catalog_)" + VERSION + r"(_windows_amd64/)",
                rf"\g<1>{version}\g<2>",
                line,
            )
        elif "releases/download/v" in line and "agent-catalog_" in line and ".zip" in line:
            line = re.sub(r"(releases/download/)v[^/]+/", rf"\g<1>v{version}/", line)
            line = re.sub(
                r"agent-catalog_" + VERSION + r"(_windows_amd64\.zip)",
                rf"agent-catalog_{version}\1",
                line,
            )
            pending = line.strip().rsplit("/", 1)[-1].strip()
        elif stripped.startswith("InstallerSha256:") and pending:
            if pending not in sums:
                raise SystemExit(f"checksums are missing {pending}")
            indent = line[: len(line) - len(line.lstrip())]
            line = f"{indent}InstallerSha256: {sums[pending]}"
            pending = ""
        out.append(line)
    result = "\n".join(out) + "\n"
    want = f"RelativeFilePath: agent-catalog_{version}_windows_amd64/agent-catalog.exe"
    if want not in result:
        raise SystemExit(f"winget manifest is missing {want!r}")
    return result


def update_manifest(path: Path, root: Path, renderer, version: str, sums: dict[str, str], check: bool) -> bool:
    if not path.exists():
        print(f"missing manifest: {path}", file=sys.stderr)
        return False
    current = path.read_text(encoding="utf-8")
    updated = renderer(current, version, sums)
    if check:
        if current != updated:
            print(f"{path} is out of date for v{version}", file=sys.stderr)
            return False
        return True
    if current != updated:
        path.write_text(updated, encoding="utf-8", newline="\n")
        print(f"updated {path.relative_to(root).as_posix()} for v{version}")
    else:
        print(f"unchanged {path.relative_to(root).as_posix()} for v{version}")
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--version", required=True, help="release version (X.Y.Z, optional leading v)")
    ap.add_argument("--checksums", required=True, type=Path, help="path to release checksums.txt")
    ap.add_argument("--repo", type=Path, default=ROOT, help="repository root (default: parent of scripts/)")
    ap.add_argument("--check", action="store_true", help="verify manifests are up to date without writing")
    args = ap.parse_args(argv)

    root = args.repo.resolve()
    version = args.version.strip()
    if version.startswith("v"):
        version = version[1:]
    if not version:
        print("--version must not be empty", file=sys.stderr)
        return 2
    if not args.checksums.exists():
        print(f"checksums file not found: {args.checksums}", file=sys.stderr)
        return 2
    sums = parse_checksums(args.checksums)
    missing = [a for a in assets(version) if a not in sums]
    if missing:
        print("checksums.txt is missing: " + ", ".join(missing), file=sys.stderr)
        return 2

    for rel, renderer in (
        (FORMULA, render_formula),
        (BUCKET, render_bucket),
        (WINGET, render_winget),
    ):
        if not update_manifest(root / rel, root, renderer, version, sums, args.check):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

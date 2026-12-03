"""Reject private paths, VM media and credential-like material in public artifacts."""

import argparse
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib
import zipfile

FORBIDDEN = {
    ".continuation",
    ".development",
    "reference",
    ".venv",
    "CONTINUATION.md",
    "SCRATCH.md",
    "registry.sqlite3",
    "guest-credentials.json",
    "ownership.json",
    "identity-hmac.key",
}
MEDIA = {".iso", ".ipsw", ".qcow2", ".raw", ".cpio", ".partial", ".bin", ".img", ".pkg", ".msi", ".exe"}
PATTERNS = [
    re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(rb"-----BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY-----"),
    re.compile(rb'vnc://[^\s"<>]*:[^\s"<>]*@'),
    re.compile(rb"https://chatgpt\.com/(?:c|share)/[A-Za-z0-9-]+"),
    re.compile(rb"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"),
]


def check(name: str, data: bytes | None = None) -> None:
    path = Path(name)
    if any(part in FORBIDDEN for part in path.parts) or path.suffix.lower() in MEDIA:
        raise SystemExit(f"Private/generated path in publication: {name}")
    if data is not None and any(pattern.search(data) for pattern in PATTERNS):
        raise SystemExit(f"Credential/private conversation pattern in publication: {name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", action="store_true", help="Also audit all reachable public Git objects")
    args = parser.parse_args()
    tracked = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    current_source = project["name"].replace("-", "_") + "-" + project["version"]
    count = 0
    for name in filter(None, tracked):
        file = Path(name)
        check(name, file.read_bytes() if file.is_file() else None)
        count += 1
    for artifact in Path("dist").glob("*"):
        if artifact.suffix == ".whl":
            with zipfile.ZipFile(artifact) as archive:
                for name in archive.namelist():
                    check(name, archive.read(name))
        elif artifact.name.endswith(".tar.gz"):
            with tarfile.open(artifact) as archive:
                if artifact.name == current_source + ".tar.gz":
                    names = set(archive.getnames())
                    missing = [
                        name
                        for name in tracked
                        if name.startswith("scripts/") and current_source + "/" + name not in names
                    ]
                    if missing:
                        raise SystemExit("Public script missing from current source archive: " + ", ".join(missing))
                for member in archive.getmembers():
                    stream = archive.extractfile(member) if member.isfile() else None
                    check(member.name, stream.read() if stream else None)
    history_blobs = 0
    if args.history:
        objects = subprocess.check_output(["git", "rev-list", "--objects", "--all"]).decode().splitlines()
        for row in objects:
            identity, _, name = row.partition(" ")
            kind = subprocess.check_output(["git", "cat-file", "-t", identity]).strip()
            if name:
                check(name)
            if kind == b"blob":
                check(name or identity, subprocess.check_output(["git", "cat-file", "blob", identity]))
                history_blobs += 1
    print(f"Public audit passed: {count} tracked files, current dist artifacts, {history_blobs} historical blobs.")


if __name__ == "__main__":
    main()

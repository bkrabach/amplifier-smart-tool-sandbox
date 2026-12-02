"""Reject private paths, VM media and credential-like material in public artifacts."""

from pathlib import Path
import re
import subprocess
import tarfile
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
}
MEDIA = {".iso", ".ipsw", ".qcow2", ".raw", ".cpio", ".partial", ".bin", ".img", ".pkg", ".msi", ".exe"}
PATTERNS = [
    re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(rb"-----BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY-----"),
    re.compile(rb'vnc://[^\s"<>]*:[^\s"<>]*@'),
    re.compile(rb"https://chatgpt\.com/(?:c|share)/[A-Za-z0-9-]+"),
]


def check(name: str, data: bytes | None = None) -> None:
    path = Path(name)
    if any(part in FORBIDDEN for part in path.parts) or path.suffix.lower() in MEDIA:
        raise SystemExit(f"Private/generated path in publication: {name}")
    if data is not None and any(pattern.search(data) for pattern in PATTERNS):
        raise SystemExit(f"Credential/private conversation pattern in publication: {name}")


def main() -> None:
    tracked = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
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
                for member in archive.getmembers():
                    stream = archive.extractfile(member) if member.isfile() else None
                    check(member.name, stream.read() if stream else None)
    print(f"Public path/content audit passed for {count} tracked files and current dist artifacts.")


if __name__ == "__main__":
    main()

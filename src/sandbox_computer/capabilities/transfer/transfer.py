"""Bounded regular-file staging; guest paths never become host destinations."""

import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import stat
import uuid

from sandbox_computer.capabilities.lifecycle.lifecycle import _owned
from sandbox_computer.providers.qemu import QemuProvider
from sandbox_computer.providers.qmp import QMP
from sandbox_computer.runtime.store import Store, digest, now
from sandbox_computer.schemas import SandboxComputerError

MAX_BYTES = 16 * 1024 * 1024


def _guest_path(path: str, windows: bool) -> str:
    if windows:
        value = PureWindowsPath(path)
        if (
            value.drive.lower() != "c:"
            or value.root != "\\"
            or len(value.parts) < 3
            or value.parts[1].lower() != "sandbox"
        ):
            raise SandboxComputerError(
                "unsafe-guest-path",
                "Windows transfers are scoped to C:\\sandbox\\.",
                "Use an explicit file below the guest staging root.",
            )
    else:
        value = PurePosixPath(path)
        if not value.is_absolute() or len(value.parts) < 3 or value.parts[1] != "workspace":
            raise SandboxComputerError(
                "unsafe-guest-path",
                "Transfers are scoped to /workspace/ inside the guest.",
                "Use an explicit file below the guest staging root.",
            )
    if ".." in value.parts or "\x00" in path:
        raise SandboxComputerError(
            "unsafe-guest-path",
            "Traversal and NUL bytes are forbidden.",
            "Use a normalized file path below the guest staging root.",
        )
    return str(value)


def transfer(
    identity: str,
    direction: str,
    guest_path: str,
    owner: str,
    source: Path | None = None,
    state_root: Path | None = None,
) -> dict[str, object]:
    store = Store(state_root)
    with store.lock(identity):
        value = _owned(store, identity, owner, None)
        baseline = store.baseline(value.baseline_id, value.baseline_revision)
        if baseline.spec.provider != "qemu" or not baseline.spec.guest_agent:
            raise SandboxComputerError(
                "unsupported-operation",
                "File staging requires an explicitly prepared QEMU guest-agent baseline.",
                "Use an instrumented baseline; no host mount or helper is enabled implicitly.",
            )
        path = _guest_path(guest_path, baseline.spec.guest_os == "windows")
        if baseline.spec.guest_os == "windows":
            raise SandboxComputerError(
                "unsupported-operation",
                "Windows no-follow file staging is not qualified.",
                "Keep the artifact in the guest until this boundary is supported.",
            )
        provider = QemuProvider(store.root)
        if provider.status(identity) != "running":
            raise SandboxComputerError(
                "invalid-state", "Transfers require a running guest.", "Inspect and explicitly start or resume it."
            )
        if direction == "upload":
            if source is None:
                raise SandboxComputerError(
                    "missing-input", "Upload source is required.", "Name an authorized regular host file."
                )
            try:
                fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except OSError as error:
                raise SandboxComputerError(
                    "unsafe-input",
                    "Cannot open the named regular upload file without following a link.",
                    "Use an existing authorized regular file.",
                ) from error
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                    raise SandboxComputerError(
                        "unsafe-input",
                        "Only regular files of at most 16 MiB may be staged.",
                        "Split large artifacts and never provide links, directories or devices.",
                    )
                with os.fdopen(fd, "rb", closefd=False) as file:
                    content = file.read(MAX_BYTES + 1)
                if len(content) > MAX_BYTES:
                    raise SandboxComputerError(
                        "input-too-large",
                        "The input grew beyond its bound.",
                        "Use a stable regular file of at most 16 MiB.",
                    )
            finally:
                os.close(fd)
            checked = provider.execute(
                identity,
                [
                    "/bin/sh",
                    "-c",
                    'test ! -L "$1" && { test ! -e "$1" || test -f "$1"; } && case "$(realpath "$(dirname "$1")")" in /workspace|/workspace/*) exit 0;; *) exit 1;; esac',
                    "upload-scope",
                    path,
                ],
                10,
            )
            if checked.exit_code:
                raise SandboxComputerError(
                    "unsafe-guest-path",
                    "Upload destination is a link or outside guest staging.",
                    "Use a regular file in a real directory below /workspace.",
                )
            with QMP(provider.socket(identity, "agent"), guest_agent=True) as agent:
                handle = agent.call("guest-file-open", {"path": path, "mode": "wb"})
                try:
                    for offset in range(0, len(content), 32768):
                        data = content[offset : offset + 32768]
                        result = agent.call(
                            "guest-file-write", {"handle": handle, "buf-b64": base64.b64encode(data).decode()}
                        )
                        if result.get("count") != len(data):
                            raise SandboxComputerError(
                                "transfer-incomplete",
                                "Guest accepted only part of the upload.",
                                "Inspect the staged guest file before another operation.",
                            )
                finally:
                    agent.call("guest-file-close", {"handle": handle})
            return {
                "instance_id": identity,
                "guest_path": path,
                "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "direction": "upload",
            }
        if direction != "export":
            raise SandboxComputerError(
                "invalid-transfer",
                "Transfer direction must be upload or export.",
                "Use an explicit supported transfer operation.",
            )
        if baseline.spec.guest_os == "windows":
            raise SandboxComputerError(
                "unsupported-operation",
                "Windows no-follow export qualification is not yet established.",
                "Keep the Windows artifact in the guest; do not silently weaken path checks.",
            )
        # The guest may return arbitrary data, but cannot choose or overwrite any host path.
        checked = provider.execute(
            identity,
            [
                "/bin/sh",
                "-c",
                'test -f "$1" && test ! -L "$1" && case "$(realpath "$1")" in /workspace/*) exit 0;; *) exit 1;; esac',
                "scope-check",
                path,
            ],
            10,
        )
        if checked.exit_code:
            raise SandboxComputerError(
                "unsafe-guest-path",
                "The guest artifact is not an in-scope regular file.",
                "Export an explicit regular file below /workspace without links or traversal.",
            )
        staging = store.root / "staging" / ("export-" + uuid.uuid4().hex)
        staging.mkdir(mode=0o700)
        destination = staging / "artifact"
        count = 0
        try:
            with destination.open("xb") as output, QMP(provider.socket(identity, "agent"), guest_agent=True) as agent:
                handle = agent.call("guest-file-open", {"path": path, "mode": "rb"})
                try:
                    while True:
                        block = agent.call("guest-file-read", {"handle": handle, "count": 32768})
                        data = base64.b64decode(block.get("buf-b64", ""), validate=True)
                        count += len(data)
                        if count > MAX_BYTES:
                            raise SandboxComputerError(
                                "artifact-too-large",
                                "Export exceeded 16 MiB.",
                                "Select a bounded artifact; the partial host output was removed.",
                            )
                        output.write(data)
                        if block.get("eof"):
                            break
                        if not data:
                            raise SandboxComputerError(
                                "transfer-incomplete",
                                "Guest read returned no progress.",
                                "Inspect the guest artifact and retry explicitly.",
                            )
                finally:
                    agent.call("guest-file-close", {"handle": handle})
            provenance = {
                "instance_id": identity,
                "baseline_id": value.baseline_id,
                "baseline_revision": value.baseline_revision,
                "guest_path": path,
                "artifact": str(destination),
                "bytes": count,
                "sha256": digest(destination),
                "exported_at": now(),
                "authority": "staged-data-only; never executed or applied on host",
            }
            (staging / "provenance.json").write_text(json.dumps(provenance, indent=2))
            return provenance
        except BaseException:
            destination.unlink(missing_ok=True)
            raise

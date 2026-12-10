"""Bounded regular-file staging; guest paths never become host destinations."""

import base64
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import stat
import uuid

from sandbox_computer.capabilities.lifecycle.lifecycle import _owned
from sandbox_computer.engines.qemu import QemuEngine
from sandbox_computer.runtime.store import Store, digest, now
from sandbox_computer.schemas import SandboxComputerError

MAX_BYTES = 4 * 1024 * 1024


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
    if ".." in value.parts or "\x00" in path or len(os.fsencode(path)) > 1024:
        raise SandboxComputerError(
            "unsafe-guest-path",
            "Traversal and NUL bytes are forbidden.",
            "Use a normalized file path below the guest staging root.",
        )
    return str(value)


def _input_content(source: Path | None) -> bytes:
    if source is None:
        raise SandboxComputerError(
            "missing-input", "Upload source is required.", "Name an authorized regular host file."
        )
    try:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                raise ValueError("Not a bounded regular file")
            with os.fdopen(fd, "rb", closefd=False) as file:
                content = file.read(MAX_BYTES + 1)
            if len(content) > MAX_BYTES or len(content) != info.st_size:
                raise ValueError("Input changed size")
            return content
        finally:
            os.close(fd)
    except (OSError, ValueError) as error:
        raise SandboxComputerError(
            "unsafe-input",
            "Upload needs a stable regular file of at most4MiB without a final symlink.",
            "Split larger artifacts or use explicit read-only installer media; no guest input was written.",
        ) from error


def _guest_result(result, direction: str, content: bytes) -> tuple[dict, bytes]:
    if result.exit_code:
        try:
            failure = json.loads(result.stderr)
            code = failure.get("code")
        except (ValueError, TypeError, AttributeError, RecursionError):
            code = None
        allowed = {
            "atomic-staging-unavailable",
            "unsafe-guest-path",
            "unsafe-guest-file",
            "input-too-large",
            "artifact-too-large",
            "guest-target-exists",
            "guest-path-missing",
            "guest-file-access-denied",
            "transfer-incomplete",
            "uncertain-transfer-effect",
            "invalid-transfer",
            "guest-transfer-failed",
        }
        named = code if isinstance(code, str) and code in allowed else "guest-transfer-failed"
        raise SandboxComputerError(
            named,
            "The atomic guest file operation did not complete reliably.",
            "Inspect the owned guest before retrying. Existing targets are never overwritten; use a fresh path. "
            "The prepared Linux Python3 runtime, openat2 and anonymous-file/link capability are required; no weaker fallback occurs.",
            details={"guest_exit_code": result.exit_code, "stderr": result.stderr[-2048:]},
        )
    try:
        value = json.loads(result.stdout)
        if not isinstance(value, dict) or value.get("direction") != direction:
            raise ValueError("Invalid transfer result")
        if type(value.get("bytes")) is not int or not 0 <= value["bytes"] <= MAX_BYTES:
            raise ValueError("Invalid count")
        scope = value.get("scope")
        required = {"root_device", "root_inode", "parent_device", "parent_inode", "resolution"}
        if direction == "export":
            required |= {"file_device", "file_inode"}
        if not isinstance(scope, dict) or set(scope) != required:
            raise ValueError("Invalid descriptor scope observation")
        if not isinstance(scope["resolution"], str) or len(scope["resolution"]) > 256:
            raise ValueError("Unbounded scope description")
        if any(type(scope[key]) is not int or not 0 <= scope[key] < 2**64 for key in required - {"resolution"}):
            raise ValueError("Invalid descriptor identity")
        if direction == "upload":
            data = content
        else:
            encoded = value["data"]
            if not isinstance(encoded, str) or len(encoded) > ((MAX_BYTES + 2) // 3) * 4:
                raise ValueError("Encoded output exceeds its bound")
            data = base64.b64decode(encoded, validate=True)
        if len(data) != value["bytes"] or hashlib.sha256(data).hexdigest() != value.get("sha256"):
            raise ValueError("Transfer checksum/count mismatch")
        return value, data
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        raise SandboxComputerError(
            "malformed-transfer-response",
            "Guest transfer output did not pass independent bounds/count/checksum checks.",
            "Retain the guest and inspect the requested path; no partial host output was accepted and no write is replayed.",
        ) from error


def transfer(
    identity: str,
    direction: str,
    guest_path: str,
    owner: str,
    source: Path | None = None,
    state_root: Path | None = None,
    generation: int | None = None,
) -> dict[str, object]:
    if direction not in ("upload", "export"):
        raise SandboxComputerError(
            "invalid-transfer", "Transfer direction must be upload or export.", "Choose a supported operation."
        )
    store = Store(state_root)
    with store.lock(identity):
        value = _owned(store, identity, owner, generation)
        if value.pending_action is not None:
            raise SandboxComputerError(
                "operation-recovery-required",
                "A pending lifecycle operation blocks file staging.",
                "Inspect and recover the existing operation before another guest effect.",
            )
        baseline = store.baseline(value.baseline_id, value.baseline_revision)
        spec = baseline.spec
        if (
            spec.engine != "qemu"
            or spec.guest_os != "linux"
            or not spec.guest_agent
            or not (spec.guest_python or spec.network_proxy)
        ):
            raise SandboxComputerError(
                "atomic-staging-unavailable",
                "Atomic staging requires an explicitly prepared Linux QEMU/Python3/QGA runtime.",
                "Use a disclosed prepared runtime; clean or Windows guests never fall back to a check-then-open file transfer.",
            )
        path = _guest_path(guest_path, False)
        engine = QemuEngine(store.root)
        if engine.status(identity) != "running":
            raise SandboxComputerError(
                "invalid-state", "Transfers require a running guest.", "Inspect and explicitly start or resume it."
            )
        content = _input_content(source) if direction == "upload" else b""
        header = {
            "direction": direction,
            "path": path,
            "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        }
        payload = json.dumps(header).encode() + b"\n" + content
        helper = Path(__file__).with_name("guest_transfer.py").read_text()
        try:
            result = engine.execute(identity, ["/usr/bin/python3", "-I", "-c", helper], 60, input_data=payload)
            observed, data = _guest_result(result, direction, content)
        except SandboxComputerError as error:
            if direction == "upload" and error.code in {
                "uncertain-provider-effect",
                "guest-command-timeout",
                "guest-output-truncated",
                "malformed-guest-response",
                "malformed-transfer-response",
                "uncertain-transfer-effect",
                "provider-operation-failed",
            }:
                raise SandboxComputerError(
                    "uncertain-transfer-effect",
                    "The new guest file may have been published before its acknowledgement was lost or rejected.",
                    "Explicitly export and compare the target with the expected checksum before retrying; no write is replayed.",
                    details={
                        "instance_id": identity,
                        "generation": value.generation,
                        "guest_path": path,
                        "expected_bytes": len(content),
                        "expected_sha256": hashlib.sha256(content).hexdigest(),
                        "cause": error.code,
                    },
                ) from error
            raise
        if direction == "upload":
            return {
                "instance_id": identity,
                "generation": value.generation,
                "guest_path": path,
                "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "direction": direction,
                "guest_scope_observation": observed["scope"],
                "next_step": "Inspect the newly created guest file; a moved opened directory is not its replacement.",
            }
        return stage_export(
            store.root / "staging",
            data,
            {
                "instance_id": identity,
                "generation": value.generation,
                "baseline_id": value.baseline_id,
                "baseline_revision": value.baseline_revision,
                "guest_path": path,
                "guest_scope_observation": observed["scope"],
            },
        )


def stage_export(parent: Path, data: bytes, origin: dict) -> dict:
    """Commit bounded checked bytes as untrusted data in private generated staging."""
    if len(data) > MAX_BYTES:
        raise SandboxComputerError(
            "artifact-too-large", "Export exceeds the 4 MiB bound.", "Export a smaller selected result."
        )
    staging = parent / ("export-" + uuid.uuid4().hex)
    staging.mkdir(mode=0o700)
    destination = staging / "artifact"
    try:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        provenance = {
            **origin,
            "artifact": str(destination),
            "bytes": len(data),
            "sha256": digest(destination),
            "exported_at": now(),
            "authority": "untrusted staged data only; guest observations are not attestation",
            "next_step": "Review the artifact independently before any separate authorized host application or execution.",
        }
        receipt = os.open(
            staging / "provenance.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600
        )
        with os.fdopen(receipt, "w") as output:
            json.dump(provenance, output, indent=2)
            output.flush()
            os.fsync(output.fileno())
        return provenance
    except OSError as error:
        with suppress(OSError):
            destination.unlink(missing_ok=True)
            (staging / "provenance.json").unlink(missing_ok=True)
        raise SandboxComputerError(
            "artifact-staging-failed",
            "The checked export could not be committed to private host staging.",
            "Inspect private staging capacity/permissions and any retained partial data before explicitly continuing.",
            details={"staging_directory": str(staging)},
        ) from error
    except BaseException:
        with suppress(OSError):
            destination.unlink(missing_ok=True)
            (staging / "provenance.json").unlink(missing_ok=True)
        raise

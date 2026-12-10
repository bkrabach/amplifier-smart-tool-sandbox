"""One installed or explicitly included QEMU tool set; never installs or edits PATH."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess

from sandbox_computer.runtime.store import digest
from sandbox_computer.schemas import SandboxComputerError

PREFIX_ENV = "SANDBOX_COMPUTER_ENGINE_PREFIX"


def host_architecture() -> str:
    value = platform.machine().lower()
    return {"aarch64": "arm64", "amd64": "x86_64"}.get(value, value)


def _error(message: str, missing: list[str] | None = None) -> SandboxComputerError:
    return SandboxComputerError(
        "missing-prerequisite",
        message,
        "Supply compatible installed tools or an explicitly verified included engine prefix; no tools are downloaded or installed.",
        details={"missing": missing or [message]},
    )


def _program(path: str | Path, prefix: Path | None = None) -> Path:
    result = Path(path).resolve(strict=True)
    if not result.is_file() or not os.access(result, os.X_OK) or (prefix and not result.is_relative_to(prefix)):
        raise ValueError("Tool is not an executable file in its selected location")
    return result


def _version(path: Path, kind: str) -> str:
    result = subprocess.run(
        [str(path), "-version" if kind == "xorriso" else "--version"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    pattern = {
        "system": r"QEMU (?:PC )?emulator version (\d+\.\d+\.\d+)",
        "image": r"qemu-img version (\d+\.\d+\.\d+)",
        "xorriso": r"xorriso(?: version\s*:\s*| )(\d+\.\d+\.\d+)",
    }[kind]
    found = re.search(pattern, result.stdout + result.stderr)
    if result.returncode or not found:
        raise ValueError(f"Cannot verify {kind} version")
    version = found[1]
    if kind == "xorriso" and tuple(map(int, version.split("."))) < (1, 5, 6):
        raise ValueError("The fixed seed recipe requires xorriso 1.5.6 or later")
    return version


def _included_digest(prefix: Path) -> str:
    """Bind included loader/data inputs as well as the two selected executables."""
    entries = []
    for name in ("lib", "lib64", "share/qemu"):
        root = prefix / name
        if not root.exists() and not root.is_symlink():
            continue
        if not root.is_dir() or not root.resolve().is_relative_to(prefix):
            raise ValueError("Included data/library root escaped the prefix")
        for path in sorted(root.rglob("*")):
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(prefix) or (path.is_symlink() and resolved.is_dir()):
                raise ValueError("Included data/library entry is not contained")
            if resolved.is_dir():
                continue
            if not stat.S_ISREG(resolved.stat().st_mode):
                raise ValueError("Included data/library entry is not a regular file")
            entries.append((str(path.relative_to(prefix)), str(resolved.relative_to(prefix)), digest(resolved)))
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class ToolSet:
    architecture: str
    system: Path
    image: Path
    version: str
    prefix: Path | None = None
    xorriso: Path | None = None
    xorriso_version: str | None = None

    @property
    def data(self) -> Path | None:
        return self.prefix / "share/qemu" if self.prefix else None

    def firmware(self) -> tuple[Path, Path] | None:
        if self.prefix is None or self.architecture != "arm64":
            return None
        data = self.prefix / "share/qemu"
        pair = data / "edk2-aarch64-code.fd", data / "edk2-arm-vars.fd"
        for path in pair:
            if not path.is_file() or not path.resolve().is_relative_to(self.prefix):
                raise _error("Included ARM firmware is incomplete or outside its selected prefix.")
        return pair[0].resolve(), pair[1].resolve()

    def identity(self) -> dict:
        return {
            "architecture": self.architecture,
            "version": self.version,
            "system": {"path": str(self.system), "sha256": digest(self.system)},
            "image": {"path": str(self.image), "sha256": digest(self.image)},
            "prefix": str(self.prefix) if self.prefix else None,
            "included_sha256": _included_digest(self.prefix) if self.prefix else None,
        }

    def seed_identity(self) -> dict:
        if self.xorriso is None:
            raise _error("The selected tool set has no xorriso.", ["xorriso"])
        return {"path": str(self.xorriso), "sha256": digest(self.xorriso), "version": self.xorriso_version}


def resolve(architecture: str | None = None, *, seed: bool = False, firmware: bool = False) -> ToolSet:
    """Prefer a complete installed set; fallback is one exact caller-supplied prefix."""
    architecture = architecture or host_architecture()
    if architecture not in ("arm64", "x86_64"):
        raise _error("QEMU supports arm64 and x86_64 tool selections.")
    name = "qemu-system-aarch64" if architecture == "arm64" else "qemu-system-x86_64"
    names = ["qemu-img", name, *(["xorriso"] if seed else [])]
    installed = {item: shutil.which(item) for item in names}
    missing = [item for item, path in installed.items() if not path]

    def select(paths: dict, prefix: Path | None = None) -> ToolSet:
        image = _program(paths["qemu-img"], prefix)
        system = _program(paths[name], prefix)
        version = _version(system, "system")
        if _version(image, "image") != version:
            raise ValueError("Installed QEMU system and image tools have different versions")
        xorriso = _program(paths["xorriso"], prefix) if seed else None
        value = ToolSet(
            architecture, system, image, version, prefix, xorriso, _version(xorriso, "xorriso") if xorriso else None
        )
        data = value.data
        if prefix and (data is None or not data.is_dir() or not data.resolve().is_relative_to(prefix)):
            raise ValueError("Included QEMU data is missing or outside the prefix")
        if firmware and not value.firmware():
            raise ValueError("Explicit ARM firmware or an included code/vars pair is required")
        return value

    if not missing:
        try:
            return select(installed)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            missing = [str(error)]
    supplied = os.environ.get(PREFIX_ENV)
    if supplied:
        try:
            prefix = Path(supplied)
            if not prefix.is_absolute() or ".." in prefix.parts:
                raise ValueError("Included engine prefix must be an exact absolute path")
            prefix = prefix.resolve(strict=True)
            return select({item: prefix / "bin" / item for item in names}, prefix)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise _error("Included engine tools could not be verified: " + str(error)) from error
    raise _error("Engine preparation needs: " + "; ".join(missing), missing)


def restore(value: object, architecture: str, *, verify_files: bool = True) -> ToolSet:
    """Existing guests never replace their recorded tools with today's preference."""
    try:
        if not isinstance(value, dict) or set(value) != {
            "architecture",
            "version",
            "system",
            "image",
            "prefix",
            "included_sha256",
        }:
            raise ValueError("Invalid engine identity")
        if value["architecture"] != architecture or not re.fullmatch(r"\d+\.\d+\.\d+", value["version"]):
            raise ValueError("Engine architecture differs")
        prefix = Path(value["prefix"]) if value["prefix"] is not None else None
        if prefix and (not prefix.is_absolute() or ".." in prefix.parts or str(prefix) != value["prefix"]):
            raise ValueError("Recorded engine prefix moved")
        if prefix:
            if not re.fullmatch(r"[a-f0-9]{64}", value["included_sha256"]):
                raise ValueError("Missing included runtime identity")
        elif value["included_sha256"] is not None:
            raise ValueError("Unexpected included runtime identity")
        for key in ("system", "image"):
            path = Path(value[key]["path"])
            if (
                set(value[key]) != {"path", "sha256"}
                or not path.is_absolute()
                or ".." in path.parts
                or str(path) != value[key]["path"]
                or not re.fullmatch(r"[a-f0-9]{64}", value[key]["sha256"])
                or (prefix and not path.is_relative_to(prefix))
            ):
                raise ValueError("Invalid recorded tool")
        result = ToolSet(
            architecture,
            _program(value["system"]["path"], prefix) if verify_files else Path(value["system"]["path"]),
            _program(value["image"]["path"], prefix) if verify_files else Path(value["image"]["path"]),
            value["version"],
            prefix,
        )
        if verify_files and ((prefix and prefix.resolve(strict=True) != prefix) or result.identity() != value):
            raise ValueError("Recorded engine files changed")
        return result
    except (OSError, ValueError, TypeError, KeyError) as error:
        raise SandboxComputerError(
            "engine-runtime-changed",
            "The guest's recorded engine tools cannot be verified.",
            "Preserve the guest and its referenced runtime; restore those exact tools or explicitly discard the guest. No replacement is selected.",
        ) from error


def recorded(directory: Path, instance_id: str, architecture: str, *, verify_files: bool = True) -> ToolSet | None:
    """Use current owned receipts; unknown/malformed state never grants cleanup."""
    from sandbox_computer.engines import saved_state
    from sandbox_computer.runtime import process

    bindings = []
    for name in ("provider-process.json", "provider-process.json.new"):
        receipt = process.read_receipt(directory, name, instance_id)
        if receipt is not None and "engine_tools" in receipt:
            bindings.append(receipt["engine_tools"])
    for name in ("session.json", "session.json.new"):
        path = directory / name
        if path.exists() or path.is_symlink():
            if name.endswith(".new") and (directory / "session.json").exists():
                raise SandboxComputerError(
                    "saved-state-unverified",
                    "Two current saved-state receipts need reconciliation.",
                    "Keep the guest and referenced runtimes; no cleanup or replacement is authorized.",
                )
            receipt = saved_state.read_receipt(directory, partial=name.endswith(".new"))
            if "engine_tools" in receipt:
                bindings.append(receipt["engine_tools"])
    if not bindings:
        return None
    tools = restore(bindings[0], architecture, verify_files=verify_files)
    if any(binding != bindings[0] for binding in bindings[1:]):
        raise SandboxComputerError(
            "engine-runtime-changed",
            "The guest's current runtime receipts disagree.",
            "Keep the guest and referenced runtimes for explicit recovery; no replacement is chosen.",
        )
    return tools


def seed_program(value: dict, tools: ToolSet) -> Path:
    """Recheck the selected seed executable before fetching inputs or building."""
    try:
        if set(value) != {"path", "sha256", "version"} or not Path(value["path"]).is_absolute():
            raise ValueError("Invalid seed tool identity")
        path = _program(value["path"], tools.prefix)
        if str(path) != value["path"] or digest(path) != value["sha256"]:
            raise ValueError("Seed tool changed")
        return path
    except (OSError, ValueError, TypeError, KeyError) as error:
        raise SandboxComputerError(
            "source-seed-tool-changed",
            "The selected Ubuntu seed tool changed.",
            "Preserve the original operation and seed; prepare a new operation with verified tools.",
        ) from error

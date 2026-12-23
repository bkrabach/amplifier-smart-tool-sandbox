"""Integrity and runtime compatibility receipts for QEMU execution state."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat

from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.runtime.process import sync_directory
from sandbox_computer.runtime.store import digest, now
from sandbox_computer.schemas import SandboxComputerError

# Published wire-compatible network runtimes whose suspended internet-only sessions
# can be safely resumed by the current runtime (guest proxy is quiesced before
# suspend and freshly prepared after resume; virtio-serial device layout is unchanged).
_V020_NETWORK_RUNTIME: dict[str, str] = {
    "network.py": "35c9c2a8b7ba274d88cc3138813fef437954b86886249cb67fe4c157f59cabe7",
    "network_stream.py": "400621301f34d45af3cafe5e9260e1dae639dae22c8ed461a6bf87b4e3fdf95b",
    "gateway.py": "cf6f16d04545add047365a6637ac129fd795f1ab74f70ea6d690cdec153c4f8c",
}
_REACH_COMPAT_NETWORK_RUNTIME: dict[str, str] = {
    # Pre-container-egress network runtime (7e5c16d; wire-compatible virtio-serial layout
    # for both plain and reach_channel=True internet-only sessions)
    "network.py": "efc681b0226fef89125f1ec8d29394e164f19af8aa40b018e3d61c9dabd18991",
    "network_stream.py": "e869b04fe96f93f400419f8dd2540782c0ded507a8cd31c73873c6be3b2e9a4e",
    "gateway.py": "ea268e939e6df63b31644eb99dcba9286b8a188bf3215ca67c7e89e12740f2d1",
}
_DTU_COMPAT_NETWORK_RUNTIME: dict[str, str] = {
    # Pre-SO_REUSEADDR network runtime (51b6738; wire-compatible virtio-serial layout
    # for plain, reach_channel=True, and preview_channel=True internet-only sessions)
    "network.py": "588412ca425a449dac12693f6824b95bb921077fd4b0da24548368670170bd09",
    "network_stream.py": "dd5fb817e80a89757e5dd03922cbe079899a7c6aedf31480c8e781254e406e15",
    "gateway.py": "8872f0d012fd58752f70cd40f476063c7460a890573eaa54e5f1f087918992d1",
}
COMPATIBLE_NETWORK_RUNTIMES: tuple[dict[str, str], ...] = (
    _V020_NETWORK_RUNTIME,
    _REACH_COMPAT_NETWORK_RUNTIME,
    _DTU_COMPAT_NETWORK_RUNTIME,
)
# (network_runtime_hashes, supports_reach_channel, supports_preview_channel)
COMPATIBLE_NETWORK_RUNTIME_SPECS: tuple[tuple[dict[str, str], bool, bool], ...] = (
    (_V020_NETWORK_RUNTIME, False, False),
    (_REACH_COMPAT_NETWORK_RUNTIME, True, False),
    (_DTU_COMPAT_NETWORK_RUNTIME, True, True),
)


def signature(
    binary: str,
    spec: BootSpec,
    executable_digest: str | None = None,
    *,
    engine_tools: dict | None = None,
    reach_channel: bool = False,
    preview_channel: bool = False,
    network_runtime: dict[str, str] | None = None,
) -> str:
    boot_spec = spec.model_dump(mode="json", by_alias=True)
    if not spec.network_proxy:
        boot_spec.pop("network_proxy", None)  # Preserve offline signatures from registry v3.
    if not spec.guest_python:
        boot_spec.pop("guest_python", None)
    value = {
        "binary_sha256": executable_digest or digest(Path(binary)),
        "host_architecture": platform.machine(),
        "host_kernel": platform.release(),
        "boot_spec": boot_spec,
    }
    if spec.network_proxy:
        value["network_runtime"] = (
            dict(network_runtime)
            if network_runtime is not None
            else {
                name: digest(Path(__file__).with_name(name))
                for name in ("network_stream.py", "network.py", "gateway.py")
            }
        )
    if engine_tools is not None:
        value["engine_tools"] = engine_tools
    if reach_channel:
        value["reach_channel"] = True
    if preview_channel:
        value["preview_channel"] = True
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def compatible_signatures(
    binary: str,
    spec: BootSpec,
    executable_digest: str | None = None,
    *,
    engine_tools: dict | None = None,
    reach_channel: bool = False,
    preview_channel: bool = False,
) -> set[str]:
    """Current runtime signature plus any explicitly allowlisted wire-compatible prior runtimes."""
    accepted = {
        signature(
            binary,
            spec,
            executable_digest,
            engine_tools=engine_tools,
            reach_channel=reach_channel,
            preview_channel=preview_channel,
        )
    }
    if spec.network_proxy:
        for compat_runtime, supports_reach, supports_preview in COMPATIBLE_NETWORK_RUNTIME_SPECS:
            if (reach_channel and not supports_reach) or (preview_channel and not supports_preview):
                continue
            accepted.add(
                signature(
                    binary,
                    spec,
                    executable_digest,
                    engine_tools=engine_tools,
                    reach_channel=reach_channel,
                    preview_channel=preview_channel,
                    network_runtime=compat_runtime,
                )
            )
    return accepted


def seal(
    directory: Path,
    binary: str,
    spec: BootSpec,
    runtime_signature: str | None = None,
    *,
    engine_tools: dict | None = None,
    reach_channel: bool = False,
    preview_channel: bool = False,
) -> None:
    path = directory / "session.partial"
    value: dict[str, object] = {
        "complete": True,
        "sha256": digest(path),
        "bytes": path.stat().st_size,
        "signature": runtime_signature
        or signature(
            binary,
            spec,
            engine_tools=engine_tools,
            reach_channel=reach_channel,
            preview_channel=preview_channel,
        ),
        "created_at": now(),
    }
    if engine_tools is not None:
        value["engine_tools"] = engine_tools
    if reach_channel:
        value["reach_channel"] = True
    if preview_channel:
        value["preview_channel"] = True
    temporary = directory / "session.json.new"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(value, output)
        output.flush()
        os.fsync(output.fileno())
    temporary.replace(directory / "session.json")
    sync_directory(directory)


def read_receipt(directory: Path, partial: bool = False) -> dict:
    """Bounded receipt read for validation and stopped/suspended runtime references."""
    receipt = directory / "session.json"
    if partial and not receipt.exists() and (directory / "session.json.new").exists():
        receipt = directory / "session.json.new"
    try:
        if receipt.is_symlink():
            raise ValueError("unsafe saved receipt")
        fd = os.open(receipt, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("unsafe saved receipt")
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("oversized receipt")
        value = json.loads(raw)
        if (
            not isinstance(value, dict)
            or value.get("complete") is not True
            or type(value.get("bytes")) is not int
            or value["bytes"] < 0
            or not isinstance(value.get("sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["sha256"])
            or not isinstance(value.get("signature"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["signature"])
            or ("reach_channel" in value and type(value["reach_channel"]) is not bool)
            or ("preview_channel" in value and type(value["preview_channel"]) is not bool)
        ):
            raise ValueError("incomplete saved receipt")
        return {**value, "receipt_file": receipt.name}
    except (OSError, ValueError, AttributeError) as error:
        raise SandboxComputerError(
            "saved-state-unverified",
            "Saved-state receipt could not be established.",
            "Preserve the artifacts and their referenced runtime for recovery.",
        ) from error


def validate(
    directory: Path,
    binary: str,
    spec: BootSpec,
    partial: bool = False,
    *,
    reach_channel: bool = False,
    preview_channel: bool = False,
) -> dict:
    path = directory / ("session.partial" if partial else "session.bin")
    value = read_receipt(directory, partial)
    try:
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            raise ValueError("unsafe saved state")
        if (
            value.get("complete") is not True
            or value.get("bytes") != path.stat().st_size
            or path.stat().st_size > (spec.memory_mb * 2 + 1024) * 1024 * 1024
        ):
            raise ValueError("incomplete or oversized saved state")
        tools = value.get("engine_tools")
        if "engine_tools" in value:
            from sandbox_computer.engines import qemu_tools

            binary = str(qemu_tools.restore(tools, spec.architecture).system)
        recorded_reach = bool(value.get("reach_channel", False))
        recorded_preview = bool(value.get("preview_channel", False))
        accepted = compatible_signatures(
            binary,
            spec,
            engine_tools=tools,
            reach_channel=reach_channel,
            preview_channel=preview_channel,
        )
        if (
            recorded_reach != reach_channel
            or recorded_preview != preview_channel
            or value.get("signature") not in accepted
        ):
            raise SandboxComputerError(
                "saved-state-incompatible",
                "Saved state belongs to a different engine, kernel, architecture or boot configuration.",
                "Preserve it and restore the compatible runtime, or explicitly discard this instance; no cold-boot fallback occurs.",
            )
        if value.get("sha256") != digest(path):
            raise ValueError("saved-state checksum mismatch")
        return value
    except (OSError, ValueError, AttributeError) as error:
        raise SandboxComputerError(
            "saved-state-unverified",
            "Saved-state completeness or integrity could not be established.",
            "Preserve the artifacts for recovery. No replacement engine or cold boot was started.",
        ) from error

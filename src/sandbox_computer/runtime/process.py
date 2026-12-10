"""Private process receipts for reconciling acknowledged and uncertain starts."""

from collections.abc import Callable
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from sandbox_computer.schemas import SandboxComputerError


def identity(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except OSError:
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "lstart="], capture_output=True, text=True, timeout=3, check=False
        )
        return result.stdout.strip() or None


def alive(pid: int, expected: str | None) -> bool:
    if expected is None or identity(pid) != expected:
        return False
    try:
        path = Path(f"/proc/{pid}/stat")
        if path.exists() and path.read_text().rsplit(")", 1)[1].split()[0] == "Z":
            return False
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def command_hash(pid: int) -> str | None:
    try:
        path = Path(f"/proc/{pid}/cmdline")
        if path.exists():
            content = path.read_bytes()
        else:
            result = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, timeout=3, check=False
            )
            content = result.stdout.strip().encode()
        return hashlib.sha256(content).hexdigest() if content else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def boot_identity() -> str | None:
    try:
        path = Path("/proc/sys/kernel/random/boot_id")
        if path.exists():
            return path.read_text().strip()
        result = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "kern.boottime"], capture_output=True, text=True, timeout=3, check=False
        )
        found = re.search(r"\bsec\s*=\s*(\d+).*?\busec\s*=\s*(\d+)", result.stdout)
        return ":".join(found.groups()) if result.returncode == 0 and found else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def record(directory: Path, name: str, instance_id: str, pid: int, metadata: dict[str, object] | None = None) -> None:
    deadline = time.monotonic() + 1
    while True:
        started = identity(pid)
        command = command_hash(pid)
        boot = boot_identity()
        if (
            started is not None
            and command is not None
            and boot is not None
            and identity(pid) == started
            and command_hash(pid) == command
        ):
            break
        if time.monotonic() >= deadline:
            raise SandboxComputerError(
                "uncertain-provider-effect",
                "Engine started but its process identity could not be committed.",
                "Inspect the retained instance; no replacement process is started automatically.",
            )
        # procfs can transiently hide cmdline during exec. Observe the same child;
        # never repeat spawn while waiting for a stable receipt.
        time.sleep(0.01)
    value = {
        **(metadata or {}),
        "instance_id": instance_id,
        "pid": pid,
        "identity": started,
        "command_sha256": command,
        "recorded_at": time.time(),
        "boot_identity": boot,
    }
    destination = directory / name
    if destination.is_symlink():
        raise SandboxComputerError(
            "unsafe-process-receipt", "Engine process receipt is linked.", "Inspect private state before recovery."
        )
    temporary = directory / (name + ".new")
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as output:
            json.dump(value, output)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(destination)
        sync_directory(directory)
    except OSError as error:
        raise SandboxComputerError(
            "uncertain-provider-effect",
            "Engine identity receipt was not committed.",
            "Retain the started process and temporary receipt for explicit recovery; no replacement is launched.",
        ) from error


def read_receipt(directory: Path, name: str, instance_id: str) -> dict | None:
    """Read the owned receipt even after exit; this alone never proves a live process."""
    path = directory / name
    if not path.exists() and not path.is_symlink():
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("receipt is not a regular file")
            raw = source.read(65537)
        if len(raw) > 65536:
            raise ValueError("oversized receipt")
        value = json.loads(raw)
        if (
            value.get("instance_id") != instance_id
            or type(value.get("pid")) is not int
            or not isinstance(value.get("identity"), str)
        ):
            raise ValueError("invalid receipt")
        return value
    except (OSError, ValueError, AttributeError) as error:
        raise SandboxComputerError(
            "process-identity-unverified",
            "Cannot establish the recorded engine process identity.",
            "No process is adopted or killed; inspect retained state.",
        ) from error


def verified(directory: Path, name: str, instance_id: str) -> dict | None:
    value = read_receipt(directory, name, instance_id)
    if value is None:
        return None
    try:
        if not alive(value["pid"], value["identity"]):
            return None
        current_boot = boot_identity()
        if value.get("boot_identity") is None or current_boot is None:
            raise ValueError("live process has no verifiable boot identity")
        if value["boot_identity"] != current_boot:
            return None
        if value.get("command_sha256") != command_hash(value["pid"]):
            raise ValueError("process command changed")
        return value
    except (OSError, ValueError, AttributeError) as error:
        raise SandboxComputerError(
            "process-identity-unverified",
            "Cannot establish the recorded engine process identity.",
            "No process is adopted or killed; inspect retained state.",
        ) from error


def _pidfd_api() -> tuple[Callable[[int], int], Callable[[int, int], None]] | None:
    """Use libc's named pidfd APIs when portable Python omits their bindings."""
    import signal

    if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        return os.pidfd_open, signal.pidfd_send_signal
    if sys.platform != "linux":
        return None
    try:
        library = ctypes.CDLL(None, use_errno=True)
        open_fd = library.pidfd_open
        send = library.pidfd_send_signal
    except AttributeError:
        return None
    open_fd.argtypes = [ctypes.c_int, ctypes.c_uint]
    open_fd.restype = ctypes.c_int
    send.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint]
    send.restype = ctypes.c_int

    def open_process(pid: int) -> int:
        result = open_fd(pid, 0)
        if result < 0:
            raise OSError(ctypes.get_errno(), "pidfd_open failed")
        return result

    def send_signal(fd: int, number: int) -> None:
        if send(fd, number, None, 0) < 0:
            raise OSError(ctypes.get_errno(), "pidfd_send_signal failed")

    return open_process, send_signal


def stop_verified(directory: Path, name: str, instance_id: str) -> None:
    """Linux pidfds prevent PID reuse between verification and helper shutdown."""
    import signal

    value = verified(directory, name, instance_id)
    if value is None:
        return
    api = _pidfd_api()
    if api is None:
        raise SandboxComputerError(
            "resource-release-unverified",
            "A verified helper remains alive without an atomic process handle.",
            "Keep its owned state and stop it through the engine; no numeric PID is killed.",
        )
    try:
        fd = api[0](value["pid"])
    except ProcessLookupError:
        return
    except OSError as error:
        raise SandboxComputerError(
            "resource-release-unverified",
            "The kernel refused an atomic helper process handle.",
            "Preserve its owned state and inspect pidfd support/permissions; no numeric PID fallback is used.",
        ) from error
    try:
        if verified(directory, name, instance_id) is None:
            return
        try:
            api[1](fd, signal.SIGTERM)
        except ProcessLookupError:
            return
        except OSError as error:
            raise SandboxComputerError(
                "resource-release-unverified",
                "Atomic helper shutdown was refused.",
                "Preserve its owned state and inspect process permissions before explicit recovery.",
            ) from error
        deadline = time.monotonic() + 10
        while alive(value["pid"], value["identity"]):
            if time.monotonic() > deadline:
                raise SandboxComputerError(
                    "resource-release-unverified",
                    "Owned helper did not exit after a verified shutdown request.",
                    "Retain storage and inspect the helper; no force escalation is automatic.",
                )
            time.sleep(0.05)
    finally:
        os.close(fd)


def sync_directory(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

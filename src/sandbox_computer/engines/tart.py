"""Apple Silicon adapter using a private Tart home and offline Ethernet transport."""

import itertools
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import string
import subprocess
import sys
import time
from urllib.parse import urlparse

from sandbox_computer.runtime import process
from sandbox_computer.runtime.models import BootSpec, EngineFacts, ExecutionResult
from sandbox_computer.schemas import SandboxComputerError


class TartEngine:
    name = "tart"

    def __init__(self, state_root: Path) -> None:
        self.home = state_root / "tart"
        self.home.mkdir(exist_ok=True, mode=0o700)
        self.binary = os.environ.get("SANDBOX_COMPUTER_TART") or shutil.which("tart")

    def command(self, arguments: list[str], timeout: float = 120) -> str:
        if not self.binary:
            raise SandboxComputerError(
                "missing-prerequisite",
                "Tart is not installed.",
                "Install the separately licensed Tart engine or set SANDBOX_COMPUTER_TART; see docs/engines.md.",
            )
        if platform.system() != "Darwin" or platform.machine() != "arm64":
            raise SandboxComputerError(
                "unsupported-host",
                "This Tart adapter requires Apple Silicon macOS.",
                "Run it on suitable Apple hardware; no unsupported host fallback is performed.",
            )
        environment = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "TMPDIR")}
        environment["TART_HOME"] = str(self.home)
        environment["TART_NO_AUTO_PRUNE"] = "1"
        try:
            result = subprocess.run(
                [self.binary, *arguments],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=environment,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SandboxComputerError(
                "uncertain-provider-effect",
                f"Tart operation did not return: {error}",
                "Inspect the named managed VM before retrying.",
            ) from error
        if result.returncode:
            raise SandboxComputerError(
                "provider-operation-failed",
                result.stderr[-2500:] or result.stdout[-2500:],
                "Inspect the managed Tart image and prerequisites; no weaker engine is substituted.",
            )
        return result.stdout

    def facts(self) -> EngineFacts:
        compatible = platform.system() == "Darwin" and platform.machine() == "arm64"
        return EngineFacts(
            name=self.name,
            installed=bool(self.binary),
            version=self.command(["--version"]).strip() if self.binary and compatible else None,
            host_compatible=compatible,
            accelerator_accessible=compatible,
            operations=["clone", "start", "inspect", "suspend", "resume", "desktop", "destroy"],
            policies=["none"],
            limitations=[
                "Tart is a separately licensed dependency; internal-use eligibility must be established.",
                "Only offline networking is enforced. Guest helpers are never installed implicitly.",
                "Graceful guest shutdown and exec require a disclosed guest agent; a display URL alone does not verify the OS desktop.",
            ],
        )

    def clone_image(self, source: str, destination: str) -> None:
        self.command(["clone", source, destination], timeout=3600)

    def artifacts(self, identity: str) -> dict[str, Path]:
        from sandbox_computer.runtime.store import checked_id

        root = self.home / "vms" / checked_id(identity)
        files = {name: root / name for name in ("config.json", "disk.img", "nvram.bin")}
        if root.is_symlink() or any(file.is_symlink() or not file.is_file() for file in files.values()):
            raise SandboxComputerError(
                "unsafe-provider-image",
                "Tart image artifacts are missing or linked.",
                "Inspect the owned image before importing or cloning it.",
            )
        return files

    def create_macos(self, name: str, ipsw: str, disk_gb: int = 50) -> None:
        self.command(["create", f"--from-ipsw={ipsw}", "--disk-size", str(disk_gb), name], timeout=5400)

    def start(
        self, identity: str, directory: Path, spec: BootSpec, resume: bool = False, provision: bool = False
    ) -> int:
        media = input_media_arguments(spec)
        if not self.binary:
            self.command(["--version"])
        self.command(["set", identity, "--memory", str(spec.memory_mb), "--cpu", str(spec.cpus)])
        assert self.binary is not None
        command = [
            self.binary,
            "run",
            "--no-graphics",
            "--vnc-experimental",
            "--no-audio",
            "--no-usb-accessories",
            "--no-clipboard",
            "--suspendable",
            identity,
            *media,
        ]
        if provision:
            credentials = directory / "guest-credentials.json"
            if credentials.exists():
                if credentials.is_symlink():
                    raise SandboxComputerError(
                        "unsafe-credential-path",
                        "Guest credential record is a symlink.",
                        "Inspect the managed instance before preparation.",
                    )
                account = json.loads(credentials.read_text())
            else:
                account = {"username": "sbtest", "password": _guest_password()}
                fd = os.open(credentials, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w") as output:
                    json.dump(account, output)
            command += [
                "--provisioning-opts",
                "fullName=Sandbox Test,username="
                + account["username"]
                + ",password="
                + account["password"]
                + ",logsInAutomatically=true,enablesRemoteLogin=false",
            ]
        environment = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "TMPDIR")}
        environment["TART_HOME"] = str(self.home)
        environment["TART_NO_AUTO_PRUNE"] = "1"
        with (directory / "provider.log").open("ab") as log:
            child = subprocess.Popen(
                [sys.executable, "-u", "-m", "sandbox_computer.engines.tart_worker", *command],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                env=environment,
                start_new_session=True,
            )
        deadline = time.monotonic() + 45
        process.record(directory, "provider-process.json", identity, child.pid)
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise SandboxComputerError(
                    "provider-start-failed",
                    (directory / "provider.log").read_text(errors="replace")[-2500:],
                    "Inspect saved-state compatibility and the engine; the VM is retained.",
                )
            if self.status(identity) == "running":
                if spec.desktop:
                    try:
                        endpoint = urlparse(self.desktop(identity, directory)["url"])
                        if endpoint.hostname not in ("127.0.0.1", "localhost", "::1"):
                            raise SandboxComputerError(
                                "unsafe-display",
                                "Engine returned a non-loopback display endpoint.",
                                "Use an engine with private desktop transport.",
                            )
                        with socket.create_connection((endpoint.hostname, endpoint.port), timeout=1) as display:
                            if not display.recv(12).startswith(b"RFB "):
                                raise OSError("Display is not ready")
                    except (SandboxComputerError, OSError):
                        time.sleep(0.2)
                        continue
                return child.pid
            time.sleep(0.3)
        raise SandboxComputerError(
            "readiness-timeout",
            "Tart did not report a running VM in time.",
            "Inspect the retained managed instance instead of creating another.",
        )

    def status(self, identity: str) -> str:
        try:
            info = json.loads(self.command(["get", identity, "--format", "json"]))
            return info["State"].lower()
        except (SandboxComputerError, ValueError, KeyError, TypeError, AttributeError):
            return "unreachable"

    def suspend(self, identity: str, directory: Path, spec: BootSpec) -> None:
        self.command(["suspend", identity])
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            state = self.status(identity)
            if state == "suspended":
                return
            if state == "stopped":
                raise SandboxComputerError(
                    "suspend-failed",
                    "Tart stopped without reporting a saved session.",
                    "Inspect the retained guest; running-state preservation is not established.",
                )
            time.sleep(0.3)
        raise SandboxComputerError(
            "continuity-timeout",
            "Tart did not confirm saved execution state.",
            "Inspect actual engine state; shutdown is not substituted for suspension.",
        )

    def execute(self, identity: str, argv: list[str], timeout: float) -> ExecutionResult:
        try:
            output = self.command(["exec", identity, *argv], timeout=timeout)
            return ExecutionResult(instance_id=identity, exit_code=0, stdout=output, stderr="")
        except SandboxComputerError:
            raise

    def stop(self, identity: str, force: bool = False, timeout: float = 30) -> None:
        if not force:
            raise SandboxComputerError(
                "unsupported-operation",
                "Tart's stop may force termination after its timeout, so it cannot establish graceful shutdown.",
                "Shut down inside the guest and inspect the stopped state, or explicitly request force stop.",
            )
        self.command(["stop", "--timeout", "0", identity])

    def desktop(self, identity: str, directory: Path) -> dict[str, str]:
        content = (directory / "provider.log").read_text(errors="replace")
        matches = re.findall(r"vnc://[^\s\x1b]+", content)
        if not matches:
            raise SandboxComputerError(
                "desktop-unavailable",
                "No VNC connection has been reported yet.",
                "Inspect VM startup and the retained engine log.",
            )
        return {"protocol": "vnc", "url": matches[-1], "readiness": "display-channel-only"}

    def destroy(self, identity: str) -> None:
        self.command(["delete", identity])


def input_media_arguments(spec: BootSpec) -> list[str]:
    """Explicit immutable input disks only; never expose a host directory or device."""
    arguments = []
    for path in (spec.cdrom, spec.answer_iso):
        if path is None:
            continue
        if any(char in str(path) for char in (":", "\r", "\n", "\x00")) or path.is_symlink() or not path.is_file():
            raise SandboxComputerError(
                "unsafe-input-media-path",
                "Tart input media must be regular immutable files without links or option delimiters.",
                "Import an explicit read-only disk image in a private compatible registry; host devices/directories are not attached.",
            )
        arguments.append(f"--disk={path}:ro")
    return arguments


def _guest_password() -> str:
    """Meet Apple's provisioning rules without reusing any host credential."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*_-+="
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(24))
        if not all(
            any(c in group for c in password)
            for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*_-+=")
        ):
            continue
        if any(a == b for a, b in itertools.pairwise(password)):
            continue
        codes = [ord(c.lower()) for c in password]
        if any(b - a == c - b and abs(b - a) == 1 for a, b, c in zip(codes, codes[1:], codes[2:], strict=False)):
            continue
        return password


# Legacy Python import alias; new integrations use TartEngine.
TartProvider = TartEngine

"""Owned, explicit Linux QEMU proxy networking and helper lifecycle."""

import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import time

from sandbox_computer.runtime import process
from sandbox_computer.schemas import SandboxComputerError

PROXY_URL = "socks5h://127.0.0.1:1080"


def supported() -> bool:
    return platform.system() == "Linux" and shutil.which("ip") is not None and process._pidfd_api() is not None


def start(identity: str, directory: Path, endpoint: Path) -> list[str]:
    if not supported():
        raise SandboxComputerError(
            "unsupported-policy",
            "Restricted Internet currently requires Linux QEMU and the ip interface inspector.",
            "Use a qualified Linux provider or explicitly request offline networking; no NAT fallback occurs.",
        )
    if process.verified(directory, "network-process.json", identity):
        raise SandboxComputerError(
            "operation-recovery-required",
            "An owned network gateway is already running.",
            "Inspect and recover the existing instance before starting another gateway.",
        )
    if endpoint.exists():
        if endpoint.is_symlink() or not endpoint.is_socket():
            raise SandboxComputerError(
                "unsafe-control-path", "Gateway path is not a private socket.", "Inspect the retained owned state."
            )
        endpoint.unlink()
    worker = Path(__file__).with_name("gateway.py")
    if any(character in str(endpoint) for character in (",", "\n", "\r", "\x00")):
        raise SandboxComputerError(
            "unsafe-network-path",
            "Gateway executable/socket paths are incompatible with QEMU forwarding syntax.",
            "Use a private state and installation path without commas or control characters.",
        )
    with (directory / "network.log").open("ab") as log:
        child = subprocess.Popen(
            [sys.executable, "-I", str(worker), str(endpoint), str(directory), identity],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            start_new_session=True,
            env={key: value for key, value in os.environ.items() if key in ("PATH", "LANG", "LC_ALL", "TMPDIR")},
        )
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and child.poll() is None:
        try:
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(0.2)
                probe.connect(str(endpoint))
            return [
                "-chardev",
                f"socket,path={endpoint},id=restricted",
                "-device",
                "virtserialport,chardev=restricted,name=org.sandbox-computer.network",
            ]
        except OSError:
            time.sleep(0.05)
    raise SandboxComputerError(
        "network-gateway-unavailable",
        "The private restricted gateway did not become ready.",
        "Inspect the owned network.log and recover the retained instance; ordinary NAT was not enabled.",
    )


def stop(directory: Path, identity: str) -> None:
    process.stop_verified(directory, "network-process.json", identity)


def prepare_guest(provider, identity: str, resume: bool) -> dict[str, str]:
    if resume:
        code = (
            "import socket; s=socket.create_connection(('127.0.0.1',1080),timeout=5);"
            "s.sendall(bytes([5,1,0]));assert s.recv(2)==bytes([5,0]);s.close()"
        )
    else:
        code = Path(__file__).with_name("network_stream.py").read_text()
    result = provider.execute(identity, ["/usr/bin/python3", "-I", "-c", code], 20)
    if result.exit_code:
        raise SandboxComputerError(
            "guest-proxy-unavailable",
            "The explicitly prepared guest proxy did not become ready.",
            "Inspect the retained guest's Python3, virtio serial and loopback port; direct networking remains disabled.",
            details={"guest_exit_code": result.exit_code, "stderr": result.stderr[-2048:]},
        )
    return {"network_proxy_url": PROXY_URL, "network_transport": "disclosed-guest-helper-over-virtio-serial"}

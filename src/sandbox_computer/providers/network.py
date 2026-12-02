"""Owned, explicit Linux QEMU proxy networking and helper lifecycle."""

import json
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
                f"socket,path={endpoint},id=restricted,reconnect-ms=100",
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


def prepare_guest(provider, identity: str) -> dict[str, str]:
    code = Path(__file__).with_name("network_stream.py").read_text()
    result = provider.execute(identity, ["/usr/bin/python3", "-I", "-c", code], 20)
    if result.exit_code:
        raise SandboxComputerError(
            "guest-proxy-unavailable",
            "The explicitly prepared guest proxy did not become ready.",
            "Inspect the retained guest's Python3, virtio serial and loopback port; direct networking remains disabled.",
            details={"guest_exit_code": result.exit_code, "stderr": result.stderr[-2048:]},
        )
    return check_guest(provider, identity)


def check_guest(provider, identity: str) -> dict[str, str]:
    code = """
import socket,json,pathlib
record=json.loads(pathlib.Path('/run/sandbox-network-proxy.json').read_text())
pid=record['guest_proxy_pid'];assert type(pid) is int and pid>1
assert pathlib.Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')',1)[1].split()[19]==record['guest_proxy_start']
with socket.create_connection(('127.0.0.1',1080),timeout=5) as channel:
 channel.sendall(bytes([5,1,0]));assert channel.recv(2)==bytes([5,0])
print(json.dumps(record))
"""
    result = provider.execute(identity, ["/usr/bin/python3", "-I", "-c", code], 10)
    try:
        record = json.loads(result.stdout)
        if (
            result.exit_code
            or type(record["guest_proxy_pid"]) is not int
            or not str(record["guest_proxy_start"]).isdigit()
        ):
            raise ValueError("Invalid proxy receipt")
    except (ValueError, KeyError, TypeError) as error:
        raise SandboxComputerError(
            "guest-proxy-unavailable",
            "The existing prepared proxy did not pass its ownership/channel check.",
            "Inspect the retained guest and proxy; no replacement or direct network route was started.",
        ) from error
    return {
        "network_proxy_url": PROXY_URL,
        "network_transport": "disclosed-guest-helper-over-virtio-serial",
        "guest_proxy_pid": str(record["guest_proxy_pid"]),
        "guest_proxy_start": str(record["guest_proxy_start"]),
    }


def quiesce_guest(provider, identity: str, connection: dict[str, str]) -> None:
    pid = connection.get("guest_proxy_pid", "")
    started = connection.get("guest_proxy_start", "")
    if not pid.isdigit() or int(pid) <= 1 or not started.isdigit():
        raise SandboxComputerError(
            "guest-proxy-identity-unverified",
            "The owned guest proxy identity is unavailable for quiescing.",
            "Retain the guest or explicitly discard it; no unrelated guest process is stopped.",
        )
    code = """
import os,pathlib,signal,sys,select
pid=int(sys.argv[1]);expected=sys.argv[2]
def current():
 try:return pathlib.Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')',1)[1].split()[19]
 except FileNotFoundError:return None
assert hasattr(os,'pidfd_open') and hasattr(signal,'pidfd_send_signal'),'Guest pidfd support required'
observed=current()
if observed is not None:
 assert observed==expected,'Guest proxy process identity changed'
 fd=os.pidfd_open(pid)
 try:
  assert current()==expected,'Guest proxy process identity changed'
  signal.pidfd_send_signal(fd,signal.SIGTERM)
  assert select.select([fd],[],[],5)[0],'Guest proxy did not exit'
 finally:os.close(fd)
"""
    result = provider.execute(identity, ["/usr/bin/python3", "-I", "-c", code, pid, started], 10)
    if result.exit_code:
        raise SandboxComputerError(
            "guest-proxy-quiesce-failed",
            "The owned guest proxy was not confirmed quiesced before suspension.",
            "Inspect guest pidfd support and retained proxy identity; the VM was not suspended as a fallback.",
            details={"guest_exit_code": result.exit_code, "stderr": result.stderr[-2048:]},
        )

"""Owned, explicit QEMU proxy networking and helper lifecycle (Linux and macOS)."""

from collections.abc import Mapping
from contextlib import suppress
import json
import os
from pathlib import Path
import platform
import re
import socket
import stat
import subprocess
import sys
import time

from sandbox_computer.engines import gateway, network_stream
from sandbox_computer.runtime import process
from sandbox_computer.schemas import SandboxComputerError

PROXY_URL = "socks5h://127.0.0.1:1080"
HTTP_PROXY_URL = "http://127.0.0.1:1080"


def _reconnect_option(qemu_version: str | None) -> str:
    """QEMU 9.2+ uses reconnect-ms (reconnect was removed in QEMU 11); older QEMU uses reconnect."""
    if qemu_version:
        match = re.match(r"^(\d+)\.(\d+)", qemu_version.strip())
        if match and (int(match[1]), int(match[2])) >= (9, 2):
            return "reconnect-ms=1000"
    return "reconnect=1"


def supported() -> bool:
    if platform.system() not in ("Linux", "Darwin"):
        return False
    try:
        gateway.host_addresses()
        gateway.host_networks()
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return True


def _control_socket(endpoint: Path) -> Path:
    return endpoint.with_name(f"{endpoint.name}-ctl")


def _verify_private_socket(path: Path) -> None:
    if path.is_symlink():
        raise ValueError("Control socket is a symlink")
    info = path.stat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Control socket is not a private owned Unix socket")


def _control_call(
    control_path: Path, execute: str, arguments: Mapping[str, object] | None = None, *, timeout: float = 2.0
) -> dict:
    _verify_private_socket(control_path)
    payload: dict[str, object] = {"execute": execute}
    if arguments is not None:
        payload["arguments"] = arguments
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(timeout)
        channel.connect(str(control_path))
        channel.sendall((json.dumps(payload) + "\n").encode())
        buffer = bytearray()
        while b"\n" not in buffer and len(buffer) < 4096:
            chunk = channel.recv(4096 - len(buffer))
            if not chunk:
                break
            buffer.extend(chunk)
    if not buffer:
        raise EOFError("Gateway control channel closed without a reply")
    reply = json.loads(bytes(buffer).split(b"\n", 1)[0])
    if not isinstance(reply, dict) or "return" not in reply or not isinstance(reply["return"], dict):
        raise ValueError(f"Gateway control command {execute} failed: {reply}")
    return reply["return"]


def start(identity: str, directory: Path, endpoint: Path, *, qemu_version: str | None = None) -> list[str]:
    if not supported():
        raise SandboxComputerError(
            "unsupported-policy",
            "Restricted Internet requires Linux or macOS QEMU with host interface inspection.",
            "Use a qualified Linux or macOS host or explicitly request offline networking; no NAT fallback occurs.",
        )
    if process.verified(directory, "network-process.json", identity):
        raise SandboxComputerError(
            "operation-recovery-required",
            "An owned network gateway is already running.",
            "Inspect and recover the existing instance before starting another gateway.",
        )
    control = _control_socket(endpoint)
    for socket_path in (endpoint, control):
        if any(character in str(socket_path) for character in (",", "\n", "\r", "\x00")):
            raise SandboxComputerError(
                "unsafe-network-path",
                "Gateway executable/socket paths are incompatible with QEMU forwarding syntax.",
                "Use a private state and installation path without commas or control characters.",
            )
        if socket_path.exists() or socket_path.is_symlink():
            if socket_path.is_symlink() or not socket_path.is_socket():
                raise SandboxComputerError(
                    "unsafe-control-path", "Gateway path is not a private socket.", "Inspect the retained owned state."
                )
            socket_path.unlink()
    worker = Path(__file__).with_name("gateway.py")
    with (directory / "network.log").open("ab") as log:
        child = subprocess.Popen(
            [sys.executable, "-I", str(worker), str(endpoint), str(directory), identity, str(control)],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            start_new_session=True,
            env={key: value for key, value in os.environ.items() if key in ("PATH", "LANG", "LC_ALL", "TMPDIR")},
        )
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and child.poll() is None:
        try:
            if endpoint.is_socket() and control.is_socket():
                info = _control_call(control, "query-identity", timeout=0.5)
                if (
                    info.get("instance_id") == identity
                    and info.get("pid") == child.pid
                    and process.verified(directory, "network-process.json", identity) is not None
                ):
                    return [
                        "-chardev",
                        f"socket,path={endpoint},id=restricted,{_reconnect_option(qemu_version)}",
                        "-device",
                        "virtserialport,chardev=restricted,name=org.sandbox-computer.network",
                    ]
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    raise SandboxComputerError(
        "network-gateway-unavailable",
        "The private restricted gateway did not become ready.",
        "Inspect the owned network.log and recover the retained instance; ordinary NAT was not enabled.",
    )


def _stop_via_control(control_path: Path, identity: str, value: dict) -> bool:
    try:
        info = _control_call(control_path, "query-identity")
    except (OSError, ValueError):
        return not process.alive(value["pid"], value["identity"])
    if info.get("instance_id") != identity or info.get("pid") != value["pid"]:
        raise SandboxComputerError(
            "provider-identity-mismatch",
            "Gateway control channel does not identify this owned helper.",
            "Inspect retained control/process state; no stop request was sent.",
        )
    with suppress(OSError, ValueError):
        _control_call(control_path, "quit", {"instance_id": identity})
    deadline = time.monotonic() + 10
    while process.alive(value["pid"], value["identity"]):
        if time.monotonic() > deadline:
            raise SandboxComputerError(
                "resource-release-unverified",
                "Owned helper did not exit after a verified shutdown request.",
                "Retain storage and inspect the helper; no force escalation is automatic.",
            )
        time.sleep(0.05)
    return True


def stop(directory: Path, identity: str) -> None:
    value = process.verified(directory, "network-process.json", identity)
    if value is None:
        return
    control_raw = value.get("control_socket")
    if isinstance(control_raw, str) and control_raw and _stop_via_control(Path(control_raw), identity, value):
        return
    process.stop_verified(directory, "network-process.json", identity)


def prepare_guest(provider, identity: str, *, extra_listen: tuple[str, ...] = ()) -> dict[str, str]:
    validated_extra = [
        f"{host}:{port}" for host, port in (network_stream.parse_extra_listen(addr) for addr in extra_listen)
    ]
    code = Path(__file__).with_name("network_stream.py").read_text()
    argv = ["/usr/bin/python3", "-I", "-c", code]
    for addr in validated_extra:
        argv.extend(["--extra-listen", addr])
    result = provider.execute(identity, argv, 20)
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
        "network_http_proxy_url": HTTP_PROXY_URL,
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

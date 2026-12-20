"""Bounded QMP and guest-agent calls over private Unix sockets."""

import array
import base64
import binascii
import json
from pathlib import Path
import socket
import time
from typing import Any

from sandbox_computer.schemas import SandboxComputerError


class QMP:
    def __init__(self, path: Path, timeout: float = 10, guest_agent: bool = False) -> None:
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(timeout)
        self.stream = None
        try:
            self.socket.connect(str(path))
            self.stream = self.socket.makefile("rb")
            if not guest_agent:
                self._receive()
                self.call("qmp_capabilities")
        except (OSError, ValueError) as error:
            self.close()
            raise SandboxComputerError(
                "channel-unavailable",
                f"Cannot connect to {path.name}: {error}",
                "Inspect the instance and its engine log before retrying.",
            ) from error

    def __enter__(self):
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        if self.stream is not None:
            self.stream.close()
        self.socket.close()

    def _receive(self) -> dict[str, Any]:
        assert self.stream is not None
        line = self.stream.readline(16 * 1024 * 1024)
        if not line:
            raise OSError("Engine closed the control channel")
        if not line.endswith(b"\n"):
            raise ValueError("Control response exceeds its size limit")
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError("Control response is not a JSON object")
        return value

    def sync_guest(self, sync_id: int, *, max_stale_lines: int = 256) -> None:
        """Synchronize a QEMU guest-agent stream using ``guest-sync`` to drain stale queued replies."""
        if type(sync_id) is not int or sync_id <= 0:
            raise ValueError(f"sync_id must be a positive integer; got {sync_id!r}")
        message = json.dumps({"execute": "guest-sync", "arguments": {"id": sync_id}}) + "\n"
        try:
            self.socket.sendall(message.encode())
            timeout = self.socket.gettimeout()
            deadline = time.monotonic() + (timeout if timeout is not None and timeout > 0 else 10.0)
            seen = 0
            while time.monotonic() < deadline and seen < max_stale_lines:
                assert self.stream is not None
                line = self.stream.readline(16 * 1024 * 1024)
                if not line:
                    raise OSError("Engine closed the control channel")
                if not line.endswith(b"\n"):
                    raise ValueError("Control response exceeds its size limit")
                seen += 1
                try:
                    reply = json.loads(line)
                except ValueError:
                    continue
                if isinstance(reply, dict) and reply.get("return") == sync_id:
                    return
            raise TimeoutError("No matching guest-sync response before the deadline")
        except (OSError, ValueError) as error:
            raise SandboxComputerError(
                "uncertain-provider-effect",
                f"guest-sync did not return a reliable acknowledgement: {error}",
                "Inspect and reconcile the instance before retrying the operation.",
            ) from error

    def call(self, execute: str, arguments: dict[str, Any] | None = None, fd: int | None = None) -> Any:
        message = json.dumps({"execute": execute, **({"arguments": arguments} if arguments is not None else {})}) + "\n"
        try:
            if fd is None:
                self.socket.sendall(message.encode())
            else:
                self.socket.sendmsg(
                    [message.encode()], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))]
                )
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                reply = self._receive()
                if "error" in reply:
                    raise SandboxComputerError(
                        "provider-operation-failed",
                        f"{execute}: {reply['error']}",
                        "Inspect engine state; do not replay uncertain effects automatically.",
                    )
                if "return" in reply:
                    value = reply["return"]
                    if execute.startswith("guest-"):
                        _validate_guest_response(execute, value)
                    return value
            raise TimeoutError("No control response before the deadline")
        except (OSError, ValueError) as error:
            raise SandboxComputerError(
                "uncertain-provider-effect",
                f"{execute} did not return a reliable acknowledgement: {error}",
                "Inspect and reconcile the instance before retrying the operation.",
            ) from error


def _validate_guest_response(command: str, value: Any) -> None:
    """Treat even the disclosed guest agent's control responses as untrusted."""
    valid = True
    if command == "guest-file-open":
        valid = type(value) is int and value >= 0
    elif command in (
        "guest-exec",
        "guest-exec-status",
        "guest-file-read",
        "guest-file-write",
        "guest-ping",
        "guest-file-close",
    ):
        valid = isinstance(value, dict)
        if valid and command == "guest-exec":
            valid = type(value.get("pid")) is int and value["pid"] > 0
        elif valid and command == "guest-exec-status":
            valid = type(value.get("exited")) is bool
            if value.get("out-truncated") is True or value.get("err-truncated") is True:
                raise SandboxComputerError(
                    "guest-output-truncated",
                    "The guest command exceeded the agent's output capture bound.",
                    "Inspect its guest-side artifacts; incomplete output is not accepted as complete evidence.",
                )
            if valid and value["exited"]:
                valid = any(type(value.get(key)) is int for key in ("exitcode", "signal"))
                valid = valid and all(key not in value or type(value[key]) is int for key in ("exitcode", "signal"))
        elif valid and command == "guest-file-read":
            valid = type(value.get("eof")) is bool and type(value.get("count")) is int
            valid = valid and 0 <= value["count"] <= 32768
        elif valid and command == "guest-file-write":
            valid = type(value.get("count")) is int and 0 <= value["count"] <= 32768
        if valid:
            for key in ("out-data", "err-data", "buf-b64"):
                if key in value:
                    encoded = value[key]
                    try:
                        if not isinstance(encoded, str) or len(encoded) > 16 * 1024 * 1024:
                            valid = False
                            break
                        decoded = base64.b64decode(encoded, validate=True)
                        if key == "buf-b64" and len(decoded) != value.get("count"):
                            valid = False
                    except (ValueError, binascii.Error):
                        valid = False
            if command == "guest-file-read" and value.get("count", 0) and "buf-b64" not in value:
                valid = False
    if not valid:
        raise SandboxComputerError(
            "malformed-guest-response",
            f"The guest agent returned an invalid {command} response.",
            "Inspect the retained guest. The command may have taken effect and is never automatically replayed.",
        )
